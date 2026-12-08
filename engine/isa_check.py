#!/usr/bin/env python3
"""
ARMv8.0-A (Snapdragon 835 / msm8998) ISA compatibility scanner.
Detects ARMv8.1+ instructions (LSE atomics, DotProd, BF16, I8MM, SVE/SVE2, SME, MOPS, CSSC)
in AArch64 ELF executable segments.
"""

import os
import shutil
import struct
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

# Bitmask patterns for newer AArch64 instructions unsupported on ARMv8.0-A (Cortex-A73/A53).
INSTRUCTION_PATTERNS = {
    "SVE/SVE2": ((0x1E000000, 0x04000000),),
    "SME": (
        (0xFFFFFFFF, 0xD503437F),  # SMSTART SM
        (0xFFFFFFFF, 0xD503457F),  # SMSTART ZA
        (0xFFFFFFFF, 0xD503477F),  # SMSTART
        (0xFFFFFF00, 0xC0080000),  # ZERO ZA
    ),
    "BF16": (
        (0xBFE0FC00, 0x2E40FC00),  # BFDOT
        (0xFFE0FC00, 0x6E40EC00),  # BFMMLA
        (0xBFE0FC00, 0x2EC0FC00),  # BFMLALB/T
        (0xFFFFFC00, 0x1E634000),  # BFCVT
        (0xBFFFFC00, 0x0EA16800),  # BFCVTN/2
        (0xBFC0F400, 0x0F40F000),  # Indexed BFDOT
        (0xBFC0F400, 0x0FC0F000),  # Indexed BFMLALB/T
    ),
    "I8MM": (
        (0xFFE0FC00, 0x4E80A400),  # SMMLA
        (0xFFE0FC00, 0x6E80A400),  # UMMLA
        (0xFFE0FC00, 0x4E80AC00),  # USMMLA
        (0xBFE0FC00, 0x0E809C00),  # USDOT
        (0xBFC0F400, 0x0F80F000),  # Indexed USDOT
        (0xBFC0F400, 0x0F00F000),  # Indexed SUDOT
    ),
    "MOPS": (
        (0xFB200C00, 0x19000400),  # CPYF/CPY P/M/E
        (0xFBE00800, 0x19C00000),  # SET/SETG P/M/E
    ),
    "CSSC": (
        (0x7FFFFC00, 0x5AC01800),  # Scalar CTZ
        (0x7FFFFC00, 0x5AC01C00),  # Scalar CNT
        (0x7FFFFC00, 0x5AC02000),  # Scalar ABS
        (0x7FE0F000, 0x1AC06000),  # Scalar min/max, register
        (0x7FF00000, 0x11C00000),  # Scalar min/max, immediate
    ),
    "DOTPROD": (
        (0xBF20FC00, 0x0E009400),  # SDOT/UDOT (vector)
        (0xBF00F400, 0x0F00E000),  # SDOT/UDOT (indexed)
    ),
}


def _is_lse_atomic(word: int) -> bool:
    """Check for ARMv8.1 LSE atomic instructions (CAS/CASP and LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN/SWP)."""
    # CAS / CASA / CASL / CASAL: size[31:30] 001000 1 L 1 Rs 0 o0 Rt2=11111 Rn Rt
    if (word & 0x3FA07C00) == 0x08A07C00:
        return True
    # CASP / CASPA / CASPL / CASPAL: 0 sz 001000 0 L 1 Rs 0 o0 11111 Rn Rt
    if (word & 0xBFA07C00) == 0x08207C00:
        return True
    # Atomic memory ops (LDADD, LDCLR, LDEOR, LDSET, LDSMAX, LDSMIN, LDUMAX, LDUMIN, SWP):
    # size[31:30] 111000 A R 1 Rs 0 opc[14:12] 00 Rn Rt  (bit 15 == 0, bits 11:10 == 00)
    if (word & 0x3F208C00) == 0x38200000:
        opc = (word >> 12) & 0x7
        # opc 0..7 are all valid LSE atomics except 0b111? Actually opc 0..6 + SWP (opc=0b1000 has bit 15=1):
        # SWP has bit[15:12] = 1000 -> (word & 0x3F20FC00) == 0x38208000
        return opc <= 7
    if (word & 0x3F20FC00) == 0x38208000:  # SWP / SWPA / SWPL / SWPAL
        return True
    return False


def scan_elf_features(path: Path) -> Optional[Set[str]]:
    """Return unsupported-on-v8.0 feature names for an AArch64 ELF, or None if unreadable."""
    try:
        with open(path, "rb") as file:
            size = os.fstat(file.fileno()).st_size
            header = file.read(64)
            if len(header) < 20 or header[:6] != b"\x7fELF\x02\x01":
                return set()
            if struct.unpack_from("<H", header, 18)[0] != 183:  # EM_AARCH64
                return set()
            if len(header) != 64:
                return None

            ph_off = struct.unpack_from("<Q", header, 32)[0]
            ph_size = struct.unpack_from("<H", header, 54)[0]
            ph_cnt = struct.unpack_from("<H", header, 56)[0]
            if ph_size < 56 or ph_off > size or ph_cnt == 0xFFFF or ph_cnt > (size - ph_off) // ph_size:
                return None

            segments = []
            for idx in range(ph_cnt):
                file.seek(ph_off + idx * ph_size)
                seg = file.read(56)
                kind, flags = struct.unpack_from("<II", seg)
                if kind != 1 or not (flags & 1):  # PT_LOAD & PF_X
                    continue
                offset = struct.unpack_from("<Q", seg, 8)[0]
                vaddr = struct.unpack_from("<Q", seg, 16)[0]
                filesz = struct.unpack_from("<Q", seg, 32)[0]
                if offset > size or filesz > size - offset:
                    return None
                pad = -vaddr % 4
                if filesz > pad:
                    segments.append((offset + pad, filesz - pad))

            features: Set[str] = set()
            for offset, length in segments:
                file.seek(offset)
                rem = length - (length % 4)
                while rem > 0:
                    chunk = file.read(min(rem, 1024 * 1024))
                    if not chunk:
                        return None
                    for (word,) in struct.iter_unpack("<I", chunk):
                        if "LSE" not in features and _is_lse_atomic(word):
                            features.add("LSE")
                        for feat, patterns in INSTRUCTION_PATTERNS.items():
                            if feat not in features and any((word & mask) == val for mask, val in patterns):
                                features.add(feat)
                    rem -= len(chunk)
            return features
    except (OSError, struct.error):
        return None


def audit_and_substitute(
    system_root: Path,
    target_system_root: Path,
    rel_paths: List[str],
    logger,
) -> Tuple[List[str], List[str]]:
    """
    Scan rel_paths under system_root for ARMv8.1+ instructions.
    If found and a matching file exists under target_system_root, substitute it.
    Returns (substituted_paths, unresolvable_paths).
    """
    substituted: List[str] = []
    unresolved: List[str] = []

    for rel in rel_paths:
        src = system_root / rel
        if not src.exists() or src.is_symlink() or not src.is_file():
            continue
        feats = scan_elf_features(src)
        if not feats:
            continue

        feat_str = ", ".join(sorted(feats))
        base_candidate = target_system_root / rel
        if base_candidate.exists() and not base_candidate.is_symlink():
            shutil.copy2(base_candidate, src)
            substituted.append(f"{rel} ({feat_str})")
            logger.warn(f"  [ISA] Substituted {rel} (donor had {feat_str}) with poplar ARMv8.0-A base")
        else:
            unresolved.append(f"{rel} ({feat_str})")
            logger.warn(f"  [ISA] {rel} uses {feat_str} and has no poplar base equivalent")

    return substituted, unresolved
