# ColorOS 17.0.1 Port for Sony Xperia XZ1
![android](https://img.shields.io/badge/android-17-orange)
![donor](https://img.shields.io/badge/donor-OnePlus%20Ace%203%20(PJE110)-blue)
![device](https://img.shields.io/badge/target-Xperia%20XZ1%20(poplar)-green)

Android 17 (ColorOS 17) ROM porting engine for **Sony Xperia XZ1** (`G8342` / `poplar`, Snapdragon 835 `msm8998`, Linux 4.19), using **LineageOS 24.0 (`poplar`)** as the hardware/kernel/vendor base and **OnePlus Ace 3 (`PJE110`, ColorOS 17)** as the system donor.


> [!IMPORTANT]
> This device's repo has been archived and unified to [coloros-xperia](https://github.com/tozn607/coloros-xperia).

## Pre-built ROM Downloads
* [Google Drive](https://drive.google.com/drive/folders/1ZbAquHqRBA2e6Co8CUDQhzyJWaQa3NmX?usp=share_link)
* [OrangeFox Recovery](https://github.com/h0353914-yoshino/lineageos-releases/releases/download/orangefox-R12.0-20261212/OrangeFox-R12.0-16.0-20261212-Unofficial-poplar.img)


## Architecture Overview

- **Zero-Dependency Extractors (`engine/extractors.py`)**: Stream-extracts ColorOS partitions directly from `payload.bin` inside the donor OTA ZIP and reconstructs `poplar`'s `system.new.dat.br` / `vendor.new.dat.br` block images.
- **OPLUS Partition Merge & Moderate Debloat (`modules/oplus_merge`, `modules/debloat`)**: Merges ColorOS `system_ext`, `product`, and `my_*` partitions into a single System-as-Root EROFS (`lz4`) `system.img` sized to fit XZ1's fixed 5000 MB `system` partition.
- **ARMv8.0-A ISA & Base Compatibility (`engine/isa_check.py`, `modules/poplar_compat`)**: Audits core AArch64 ELFs for ARMv8.1+ instructions (LSE atomics, DotProd, SVE, I8MM, BF16, MOPS, CSSC), substituting `poplar` LineageOS 24.0 ARMv8.0-A equivalents when needed, preserving `poplar`'s 32-bit Bionic runtime for vendor HALs, and installing an early-init `/cache/neva/boot.log` diagnostic logger.
- **Boot & Packaging (`port_engine.py`)**: Patches `poplar`'s `boot.img` (`fstab.qcom` EROFS mount + `androidboot.selinux=permissive` for initial boot bring-up) and outputs standalone fastboot images (`boot.img`, `system.img`, `vendor.img`) or a TWRP-flashable ZIP.

## Quick Start

Place both firmware zips in `input/`:
- `PJE110_17.0.1.200.zip`
- `lineage-24.0-*-poplar.zip`

```bash
# Build standalone fastboot images
./neva.sh --clean --img

# Or build a TWRP/Recovery flashable ZIP
./neva.sh --clean --zip
```

Outputs are generated in `output/`:
- `output/boot.img`
- `output/system.img`
- `output/vendor.img`
- `output/coloros-poplar-*.zip` (when `--zip` is used)

## Credits
- https://github.com/h0353914-yoshino/lineageos-releases 
- https://github.com/MysticGSI/mysticgsi
