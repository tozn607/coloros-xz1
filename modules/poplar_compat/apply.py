#!/usr/bin/env python3
"""
Sony Xperia XZ1 (poplar / msm8998) Compatibility Module (order=30)
1. ARMv8.0-A ISA audit & base substitution from poplar LineageOS 24.0
2. 32-bit Bionic runtime preservation for XZ1's 32-bit vendor HALs
3. OPLUS binder monitor / audio / root symlink alignment
4. SELinux context & CIL alignment + diagnostic secilc check
5. Persistent early-init boot logger (/cache/neva/boot.log)
"""

import os
import re
import shutil
import subprocess
from pathlib import Path
from engine.fs_utils import copy_tree_merge, patch_file_content
from engine.isa_check import audit_and_substitute


CORE_ELF_PATHS = [
    "bin/init",
    "bin/bootstrap/linker64",
    "bin/linker64",
    "bin/app_process64",
    "bin/servicemanager",
    "bin/hwservicemanager",
    "bin/surfaceflinger",
    "bin/netd",
    "bin/vold",
    "bin/lmkd",
    "lib64/libc.so",
    "lib64/bootstrap/libc.so",
    "lib64/libm.so",
    "lib64/bootstrap/libm.so",
    "lib64/libdl.so",
    "lib64/bootstrap/libdl.so",
    "lib64/libart.so",
    "lib64/libbinder.so",
    "lib64/libgui.so",
    "lib64/libui.so",
]


def _resolve_sar_root(fs_dir: Path) -> Path:
    base = fs_dir / "system"
    nested = base / "system"
    if nested.exists() and (nested / "system").is_dir():
        return nested
    return base


def _resolve_target_sys_inner(target_fs_dir: Path) -> Path:
    for cand in (
        target_fs_dir / "system" / "system" / "system",
        target_fs_dir / "system" / "system",
        target_fs_dir / "system",
    ):
        if (cand / "bin").is_dir() and (cand / "lib64").is_dir():
            return cand
    return target_fs_dir / "system" / "system"


def _drop_lines_containing(path: Path, needles):
    if not path.exists() or not path.is_file():
        return
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()
    filtered = [ln for ln in lines if not any(n in ln for n in needles)]
    if len(filtered) != len(lines):
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(filtered)


def _patch_oplus_bindermonitor(sys_inner: Path, logger):
    so_path = sys_inner / "system_ext" / "lib64" / "liboplusbindermonitor.so"
    if not so_path.exists():
        return
    old = bytes.fromhex("D40000B500088052")
    new = bytes.fromhex("D40000B500078052")
    data = so_path.read_bytes()
    if old in data:
        so_path.write_bytes(data.replace(old, new))
        logger.info("  [+] Applied OPLUS liboplusbindermonitor.so hexpatch")


def _patch_fstab_text(txt: str) -> str:
    erofs_line = (
        "/dev/block/by-name/system                                    "
        "/system                   erofs   ro"
        "                                                                                                   "
        "wait,first_stage_mount"
    )
    if "erofs" not in txt:
        new_lines = []
        inserted = False
        for ln in txt.splitlines():
            if not inserted and "/dev/block/by-name/system" in ln and "/system" in ln and "ext4" in ln:
                new_lines.append(erofs_line)
                inserted = True
            new_lines.append(ln)
        txt = "\n".join(new_lines) + "\n"
    txt = re.sub(r",?fileencryption=[^, \t\r\n]+", "", txt)
    txt = re.sub(r",,+", ",", txt)
    txt = re.sub(r",([ \t])", r"\1", txt)
    return txt


def _mark_service_updatable(rc_path: Path, service_names: set[str], logger):
    """Add `updatable` to targeted init services so init defers them until APEXes are ready."""
    if not rc_path.exists():
        return
    raw = rc_path.read_text(encoding="utf-8", errors="ignore")
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.splitlines(keepends=True)

    out_lines = []
    added = []
    current_svc = None
    has_updatable = False
    last_indented_idx = None

    def _flush_service():
        nonlocal current_svc, has_updatable, last_indented_idx
        if current_svc and not has_updatable and last_indented_idx is not None:
            out_lines.insert(last_indented_idx + 1, "    updatable\n")
            added.append(current_svc)
        current_svc = None
        has_updatable = False
        last_indented_idx = None

    for line in lines:
        stripped = line.strip()
        is_top_level = bool(line) and not line[0].isspace() and not stripped.startswith("#")
        if is_top_level:
            _flush_service()
            m = re.match(r"^service\s+(\S+)\s+", line)
            if m and m.group(1) in service_names:
                current_svc = m.group(1)
        elif current_svc:
            if re.match(r"^\s+updatable\b", line):
                has_updatable = True
            if stripped and not stripped.startswith("#") and line[0].isspace():
                last_indented_idx = len(out_lines)
        out_lines.append(line)

    _flush_service()
    new_text = "".join(out_lines)
    if new_text != raw:
        rc_path.write_text(new_text, encoding="utf-8")
        if added:
            logger.info(f"  [+] Marked {', '.join(added)} as updatable in {rc_path.name}")


def _install_boot_logger(sys_inner: Path, target_vendor: Path, logger):
    vendor_fstab = target_vendor / "etc" / "fstab.qcom"
    if vendor_fstab.exists():
        sys_fstab = sys_inner / "etc" / "fstab.qcom"
        sys_fstab.write_text(_patch_fstab_text(vendor_fstab.read_text(encoding="utf-8", errors="ignore")), encoding="utf-8")
        logger.info("  [+] Installed /system/etc/fstab.qcom (EROFS + no fileencryption=ice)")

    init_dir = sys_inner / "etc" / "init"
    init_dir.mkdir(parents=True, exist_ok=True)
    rc_path = init_dir / "neva_bootlog.rc"
    rc_content = """# ColorOS-XZ1 persistent boot diagnostic logger
on post-fs-data
    mkdir /data/neva 0775 shell log
    start neva_bootlog

service neva_bootlog /system/bin/sh -c "rm -f /data/neva/boot.log; /system/bin/logcat -b all -v threadtime -f /data/neva/boot.log & while true; do /system/bin/dmesg > /data/neva/dmesg.txt 2>/dev/null; /system/bin/getprop > /data/neva/props.txt; /system/bin/sleep 2 || break; done"
    user shell
    group shell log readproc system
    seclabel u:r:shell:s0
    disabled
    oneshot
"""
    rc_path.write_text(rc_content, encoding="utf-8")
    logger.info("  [+] Installed /system/etc/init/neva_bootlog.rc -> /data/neva/boot.log")


def apply(context):
    fs_dir = Path(context["fs_dir"])
    target_fs_dir = Path(context["target_fs_dir"])
    bin_dir = Path(context["bin_dir"])
    logger = context["logger"]

    sar_root = _resolve_sar_root(fs_dir)
    sys_inner = sar_root / "system"
    target_sys_inner = _resolve_target_sys_inner(target_fs_dir)
    target_vendor = target_fs_dir / "vendor"

    logger.info("Applying Sony Xperia XZ1 (poplar / msm8998) compatibility layer...")

    # 1. ARMv8.0-A ISA audit & base substitution
    if target_sys_inner.exists():
        logger.info("  [*] Auditing core ELFs for ARMv8.0-A (msm8998) ISA compatibility...")
        sub, unres = audit_and_substitute(sys_inner, target_sys_inner, CORE_ELF_PATHS, logger)
        logger.info(f"  [*] ISA audit complete: {len(sub)} substituted, {len(unres)} unresolved")
    else:
        logger.warn(f"Target system dir not found at {target_sys_inner}; skipping ISA substitution.")

    # 2. 32-bit Vendor HAL Bridge (if ColorOS is 64-bit-only)
    if not (sys_inner / "lib" / "libandroid.so").exists() and (target_sys_inner / "lib" / "libc.so").exists():
        logger.info("  [*] Donor is 64-bit-only; preserving poplar 32-bit Bionic runtime for vendor HALs...")
        (sys_inner / "lib").mkdir(parents=True, exist_ok=True)
        (sys_inner / "lib" / "bootstrap").mkdir(parents=True, exist_ok=True)
        for fn in ("linker", "linker_asan"):
            src_bin = target_sys_inner / "bin" / fn
            if src_bin.exists():
                shutil.copy2(src_bin, sys_inner / "bin" / fn)
            src_boot_bin = target_sys_inner / "bin" / "bootstrap" / fn
            if src_boot_bin.exists():
                (sys_inner / "bin" / "bootstrap").mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_boot_bin, sys_inner / "bin" / "bootstrap" / fn)
        copied_32 = copy_tree_merge(target_sys_inner / "lib", sys_inner / "lib", overwrite=False)
        logger.info(f"  [+] Preserved {copied_32} 32-bit runtime libraries from poplar base")

    # 3. Root mountpoints (/cache, /persist) & symlinks (/bt_firmware, /firmware) & OPLUS fixes
    for dir_name in ("persist", "bt_firmware", "firmware", "cache"):
        p = sar_root / dir_name
        if p.is_symlink():
            p.unlink()
        elif p.is_dir() and dir_name in ("bt_firmware", "firmware"):
            shutil.rmtree(p, ignore_errors=True)
    for mnt_dir in ("cache", "persist"):
        (sar_root / mnt_dir).mkdir(parents=True, exist_ok=True)
    for link_name, target in (("bt_firmware", "/vendor/bt_firmware"), ("firmware", "/vendor/firmware")):
        lp = sar_root / link_name
        if not lp.exists() and not lp.is_symlink():
            os.symlink(target, lp)

    # 3b. Port poplar's 4.19-compatible tethering/uprobestats APEXes, bpfloader, & /system/etc/bpf
    apex_dir = sys_inner / "apex"
    for glob_pat, poplar_name in (
        ("com.*tethering*", "com.android.tethering.capex"),
        ("com.*uprobestats*", "com.android.uprobestats.capex"),
    ):
        poplar_apex = target_sys_inner / "apex" / poplar_name
        if poplar_apex.exists():
            for old_ap in apex_dir.glob(glob_pat):
                old_ap.unlink(missing_ok=True)
            shutil.copy2(poplar_apex, apex_dir / poplar_name)
            logger.info(f"  [+] Ported poplar 4.19-compatible {poplar_name}")

    poplar_bpfloader = target_sys_inner / "bin" / "bpfloader"
    if poplar_bpfloader.exists():
        shutil.copy2(poplar_bpfloader, sys_inner / "bin" / "bpfloader")
        (sys_inner / "bin" / "bpfloader").chmod(0o755)
        logger.info("  [+] Ported poplar 4.19-compatible /system/bin/bpfloader")

    poplar_bpf = target_sys_inner / "etc" / "bpf"
    if poplar_bpf.exists():
        dst_bpf = sys_inner / "etc" / "bpf"
        shutil.rmtree(dst_bpf, ignore_errors=True)
        copy_tree_merge(poplar_bpf, dst_bpf, overwrite=True)
        logger.info("  [+] Ported poplar 4.19-compatible /system/etc/bpf (removed ColorOS 6.x BPF programs)")

    # 3c. Avoid duplicating APEX-provided libs in /system/lib64 (duplicate libstatssocket.so
    # breaks Zygote's AStatsSocket_close() and leaves an unbound AF_UNIX fd open at fork).
    # Instead, mark early-started graphics services as `updatable` so init defers them
    # until perform_apex_config activates the default linker namespace.
    for dup_lib in (
        "libstatssocket.so",
        "libstatspull.so",
        "libcom.android.tethering.connectivity_native.so",
    ):
        (sys_inner / "lib64" / dup_lib).unlink(missing_ok=True)

    _mark_service_updatable(sys_inner / "etc" / "init" / "surfaceflinger.rc", {"surfaceflinger"}, logger)
    _mark_service_updatable(sys_inner / "etc" / "init" / "bootanim.rc", {"bootanim", "rbootanim"}, logger)

    # Remove libdolphin.so if present (can crash SurfaceFlinger on ports)
    for dp in (sys_inner / "lib64" / "libdolphin.so", sys_inner / "system_ext" / "lib64" / "libdolphin.so"):
        if dp.exists():
            dp.unlink()

    _patch_oplus_bindermonitor(sys_inner, logger)

    # Virtual audio policy XML from donor odm (if referenced by my_product)
    odm_dir = fs_dir / "odm" / "odm" if (fs_dir / "odm" / "odm").is_dir() else fs_dir / "odm"
    odm_audio = odm_dir / "etc" / "virtual_audio_policy_configuration.xml"
    my_prod_audio = sar_root / "my_product" / "etc" / "audio_policy_configuration.xml"
    if odm_audio.exists() and my_prod_audio.exists():
        mystic_dir = sys_inner / "mystic"
        mystic_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(odm_audio, mystic_dir / "virtual_audio_policy_configuration.xml")
        patch_file_content(
            my_prod_audio,
            r"/odm/etc/virtual_audio_policy_configuration\.xml",
            "/system/mystic/virtual_audio_policy_configuration.xml",
        )
        logger.info("  [+] Copied & relinked virtual_audio_policy_configuration.xml")

    # 4. SELinux context cleanup & diagnostic secilc check
    selinux_clean = [
        "ro.opengles.version",
        "sys.usb.configfs",
        "sys.usb.controller",
        "sys.usb.config",
        "ro.build.fingerprint",
        "opengles.version",
        "actionable_compatible_property.enabled",
        "ab_ota_partitions",
        "postinstall.fstab",
    ]
    for ctx_file in (
        sys_inner / "etc" / "selinux" / "plat_property_contexts",
        sys_inner / "etc" / "selinux" / "plat_file_contexts",
        sys_inner / "system_ext" / "etc" / "selinux" / "system_ext_property_contexts",
        sys_inner / "product" / "etc" / "selinux" / "product_property_contexts",
    ):
        _drop_lines_containing(ctx_file, selinux_clean)

    plat_fc = sys_inner / "etc" / "selinux" / "plat_file_contexts"
    patch_file_content(plat_fc, r"u:object_r:logcat_exec:s0", "u:object_r:logd_exec:s0")
    patch_file_content(plat_fc, r"bpfloader_platform_exec", "bpfloader_exec")

    sysext_cil = sys_inner / "system_ext" / "etc" / "selinux" / "system_ext_sepolicy.cil"
    sysext_debug_cil = sys_inner / "system_ext" / "etc" / "selinux" / "system_ext_sepolicy_debug.cil"
    _drop_lines_containing(sysext_cil, ["genfscon"])
    _drop_lines_containing(sysext_debug_cil, ["genfscon"])

    # Resolve split SELinux CIL type vs typeattribute conflicts against poplar's vendor_sepolicy.cil
    secilc = bin_dir / "secilc"
    plat_cil = sys_inner / "etc" / "selinux" / "plat_sepolicy.cil"
    plat_debug_cil = sys_inner / "system_ext" / "etc" / "selinux" / "plat_sepolicy_debug.cil"
    prod_cil = sys_inner / "product" / "etc" / "selinux" / "product_sepolicy.cil"
    vendor_cil = target_vendor / "etc" / "selinux" / "vendor_sepolicy.cil"
    plat_pub_cil = target_vendor / "etc" / "selinux" / "plat_pub_versioned.cil"
    vers_file = target_vendor / "etc" / "selinux" / "plat_sepolicy_vers.txt"
    vers = vers_file.read_text(encoding="utf-8", errors="ignore").strip() if vers_file.exists() else "202604"

    sys_map = sys_inner / "etc" / "selinux" / "mapping" / f"{vers}.cil"
    se_map = sys_inner / "system_ext" / "etc" / "selinux" / "mapping" / f"{vers}.cil"
    prod_map = sys_inner / "product" / "etc" / "selinux" / "mapping" / f"{vers}.cil"

    if vendor_cil.exists():
        vendor_types = set()
        vendor_attrs = set()
        for vc in (vendor_cil, plat_pub_cil):
            if not vc.exists():
                continue
            for ln in vc.read_text(encoding="utf-8", errors="ignore").splitlines():
                mt = re.match(r"^\s*\(type\s+([^\s\)]+)\)", ln)
                if mt:
                    vendor_types.add(mt.group(1))
                ma = re.match(r"^\s*\(typeattribute\s+([^\s\)]+)\)", ln)
                if ma:
                    vendor_attrs.add(ma.group(1))

        sys_cils = [plat_cil, plat_debug_cil, sysext_cil, sysext_debug_cil, prod_cil]
        conflicts = set()
        for sc in sys_cils:
            if not sc.exists():
                continue
            for ln in sc.read_text(encoding="utf-8", errors="ignore").splitlines():
                mt = re.match(r"^\s*\(type\s+([^\s\)]+)\)", ln)
                if mt and mt.group(1) in vendor_attrs:
                    conflicts.add(mt.group(1))
                ma = re.match(r"^\s*\(typeattribute\s+([^\s\)]+)\)", ln)
                if ma and ma.group(1) in vendor_types:
                    conflicts.add(ma.group(1))

        if conflicts:
            logger.info(f"  [*] Resolving {len(conflicts)} split SELinux CIL conflict(s): {', '.join(sorted(conflicts))}")
            for target_cil in sys_cils + [sys_map, se_map, prod_map]:
                _drop_lines_containing(target_cil, list(conflicts))

    if secilc.exists() and plat_cil.exists() and vendor_cil.exists():
        def _run_secilc(label, plat_f, se_f):
            inputs = [p for p in (plat_f, sys_map, se_f, se_map, prod_cil, prod_map, plat_pub_cil, vendor_cil) if p.exists()]
            res = subprocess.run(
                [str(secilc), "-m", "-M", "true", "-G", "-N", "-c", "30", "-o", "/dev/null", "-f", "/dev/null"] + [str(p) for p in inputs],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if res.returncode != 0:
                err_lines = (res.stderr or res.stdout or "").splitlines()[:8]
                logger.error(f"  [-] SELinux CIL ({label}) compilation FAILED:\n      " + "\n      ".join(err_lines))
                return False
            logger.success(f"  [+] SELinux CIL ({label}) compiled cleanly!")
            return True

        if not _run_secilc("release", plat_cil, sysext_cil):
            return False
        if plat_debug_cil.exists() and sysext_debug_cil.exists():
            if not _run_secilc("debug", plat_debug_cil, sysext_debug_cil):
                return False

    # 5. Patched fstab bind-mount & persistent post-fs boot logger
    _install_boot_logger(sys_inner, target_vendor, logger)

    logger.success("XZ1 (poplar) compatibility layer applied.")
    return True
