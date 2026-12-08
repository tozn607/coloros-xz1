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


def _install_boot_logger(sys_inner: Path, logger):
    init_dir = sys_inner / "etc" / "init"
    init_dir.mkdir(parents=True, exist_ok=True)
    rc_path = init_dir / "neva_bootlog.rc"
    rc_content = """# ColorOS-XZ1 persistent early-boot diagnostic logger
on post-fs-data
    mkdir /cache/neva 0775 root system
    exec_background - root log -- /system/bin/sh -c "dmesg > /cache/neva/dmesg.txt; getprop > /cache/neva/props.txt; /system/bin/logcat -b all -v threadtime -f /cache/neva/boot.log"

on property:sys.boot_completed=1
    exec_background - root system -- /system/bin/sh -c "getprop > /cache/neva/props.txt"
"""
    rc_path.write_text(rc_content, encoding="utf-8")
    logger.info("  [+] Installed /system/etc/init/neva_bootlog.rc -> /cache/neva/boot.log")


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

    # 3. Root symlinks (/bt_firmware, /firmware) & OPLUS fixes
    for dir_name in ("persist", "bt_firmware", "firmware", "cache"):
        p = sar_root / dir_name
        if p.is_symlink():
            p.unlink()
        elif p.is_dir() and dir_name in ("bt_firmware", "firmware"):
            shutil.rmtree(p, ignore_errors=True)
    for link_name, target in (("bt_firmware", "/vendor/bt_firmware"), ("firmware", "/vendor/firmware")):
        lp = sar_root / link_name
        if not lp.exists() and not lp.is_symlink():
            os.symlink(target, lp)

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
    _drop_lines_containing(sysext_cil, ["genfscon"])

    secilc = bin_dir / "secilc"
    plat_cil = sys_inner / "etc" / "selinux" / "plat_sepolicy.cil"
    vendor_cil = target_vendor / "etc" / "selinux" / "vendor_sepolicy.cil"
    if secilc.exists() and plat_cil.exists() and vendor_cil.exists():
        cil_inputs = [str(plat_cil), str(vendor_cil)]
        for opt in (
            sys_inner / "system_ext" / "etc" / "selinux" / "system_ext_sepolicy.cil",
            sys_inner / "product" / "etc" / "selinux" / "product_sepolicy.cil",
        ):
            if opt.exists():
                cil_inputs.append(str(opt))
        res = subprocess.run(
            [str(secilc), "-M", "true", "-G", "-N", "-c", "30", "-o", "/dev/null", "-f", "/dev/null"] + cil_inputs,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if res.returncode == 0:
            logger.success("  [+] SELinux CIL diagnostic check passed!")
        else:
            first_err = (res.stderr or "").splitlines()[:5]
            logger.warn(f"  [!] SELinux CIL diagnostic reported issues (booting permissive): {' | '.join(first_err)}")

    # 5. Persistent early-init boot logger
    _install_boot_logger(sys_inner, logger)

    logger.success("XZ1 (poplar) compatibility layer applied.")
    return True
