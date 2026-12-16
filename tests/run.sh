#!/usr/bin/env bash
# One-shot test runner: build, synthetic regression (hard gate), corpus accuracy
# (informational; needs a local firmware corpus), and a short fuzz smoke (needs clang).
set -euo pipefail
cd "$(dirname "$0")/.."

echo "[1/4] build (Release, -Wall -Wextra)"
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build -j >/dev/null
echo "  ok"

echo "[2/4] unit tests + synthetic sample regression (hard gate)"
./build/moria_unit
python3 tests/test_samples.py
# Extraction round-trip (hard gate when mksquashfs is present; self-skips if not).
python3 tests/test_extract.py
# Human -e extraction-tree rendering (self-contained hard gate; stdlib fixtures).
python3 tests/test_human_tree.py
# GPT/MBR partition-table identify + region map (synthetic + real-tool round-trip).
python3 tests/test_partition.py
# SPIFFS identify + byte-exact extract (geometry inference; synthetic + real mkspiffs).
python3 tests/test_spiffs.py
# LittleFS identify + byte-exact extract (synthetic + real mklittlefs round-trip).
python3 tests/test_littlefs.py
# Partition-boundary overrun: a stale finding must not hide a real partition (PR #33).
python3 tests/test_partition_overlap.py
# -E per-section entropy column on findings + members (human + JSON).
python3 tests/test_entropy.py
# ESP32 partition-table region map + NVS identify/extract (synthetic, self-contained).
python3 tests/test_esp32_part.py
# Ingenic jzlzma RAW form: uImage ih_comp=lzma fallback decode + FP regression
# (no standalone scanner for the magicless raw stream).
python3 tests/test_jzlzma_raw.py
python3 tests/test_esp32_nvs.py
# Legacy block filesystems: NILFS2/Minix/ReiserFS/UFS/APFS/LogFS identify (+ real mkfs.minix).
python3 tests/test_legacy_fs.py
# FAT12/16/32 identify: the FS-type label must be confirmed by the BPB (power-of-two
# bytes-per-sector/sectors-per-cluster, non-zero FAT count), not matched on its own.
python3 tests/test_fat_id.py
# ReiserFS extraction: synthetic 3.5/3.6 round-trip + real empty mkreiserfs image.
python3 tests/test_reiserfs_extract.py
# NILFS2 extraction: empty real image + populated round-trip (self-skips without privilege).
python3 tests/test_nilfs2_extract.py
# HFS+ extraction: synthetic round-trip (extents-overflow, '/'-in-name, decmpfs/resource-fork
# diagnostics), a mid-walk --max-files cap, and corruption robustness.
python3 tests/test_hfsplus_extract.py
# romfs oversized-size-field clamp (issue #68): crafted size must not crash/over-allocate.
python3 tests/test_romfs_sizecap.py
# LUKS1/LUKS2 identify with header parameters (synthetic + real cryptsetup).
python3 tests/test_luks.py
# Legacy standalone .lzma identify (verified via trial-decode) + byte-exact extract + FP guards.
python3 tests/test_lzma.py
# bzip2 identify requires the 48-bit stream block magic, not just "BZh<n>" (FP guard).
python3 tests/test_bzip2.py
# Ingenic jzlzma (hardware LZ77) identify (verified via trial-decode) + byte-exact
# extract + recursion + FP guards.
python3 tests/test_jzlzma.py
# GIF/PNG sized to their real terminator (0x3B / IEND), not to EOF (issue #58).
python3 tests/test_image_size.py
# sxverity container (SpaceX dm-verity wrapper) identify + payload + FP guards (#55).
python3 tests/test_sxverity.py
# D-Link OTA container (Realtek Ameba single-byte-XOR) identify + derived-key descramble + FP guards.
python3 tests/test_dlink_ota.py
# RFP section extraction + LZARI decode round-trip (self-contained hard gate).
python3 tests/test_rae_rfp.py
# Windows CE XIP ROM: ROMHDR resolution, module PE rebuild, CECompress decode.
python3 tests/test_wince_rom.py
# MS-CAB: stored/MSZIP/LZX folders + the CE installer _setup.xml install tree.
python3 tests/test_cab.py
# Windows CE registry hive: value-record recovery and its false-positive guard.
python3 tests/test_wince_hive.py
# CFBF/MSI compound files: FAT-chained (non-contiguous) stream reassembly.
python3 tests/test_cfbf.py
# VBF block extraction + LZSS decode round-trip (self-contained hard gate).
python3 tests/test_vbf.py
# VFW firmware container: CRC-32-verified extraction round-trip + confidence tiers.
python3 tests/test_vfw.py
# Extracted entries keep their source mtimes (zip/tar/cpio + maker-tool filesystems, issue #83).
python3 tests/test_mtime.py
# Philips Sonicare ".upg": identification (tag-gated verified), label clamp, extraction round-trip.
python3 tests/test_sonicare_upg.py
echo
python3 tests/test_uboot_env.py
echo
python3 tests/test_vbmeta.py
echo
python3 tests/test_fit_signing.py
# UPX PackHeader detection + tampered-header heuristic (self-contained; also
# cross-checks the real `upx` tool when installed).
python3 tests/test_upx.py
# UPX unpacking: moria -e must reproduce `upx -d` byte-for-byte (self-skips
# without the `upx` tool; adds cross-arch packs when a toolchain is present).
python3 tests/test_upx_extract.py

echo "[3/4] the corpus accuracy (informational)"
if [ -d "${MORIA_CORPUS:-corpus}" ]; then
  python3 tests/accuracy.py || echo "  (accuracy gate reported failures — review above)"
else
  echo "  (a local firmware corpus not present, skipped)"
fi

echo "[4/4] fuzz smoke, 15s (informational)"
if command -v clang++ >/dev/null 2>&1; then
  fuzz/build.sh >/dev/null 2>&1
  # libFuzzer WRITES new inputs into its corpus dir, so seed a throwaway
  # fuzz/corpus (gitignored) from the fixtures — never point it at tests/samples.
  mkdir -p fuzz/corpus && cp -n tests/samples/* fuzz/corpus/ 2>/dev/null || true
  if ./fuzz_scan -max_total_time=15 -rss_limit_mb=4096 fuzz/corpus >/dev/null 2>&1; then
    echo "  fuzz OK (no crashes)"
  else
    echo "  FUZZ CRASH — investigate"; exit 1
  fi
  rm -f fuzz_scan
else
  echo "  (clang++ not present, skipped)"
fi

echo "ALL DONE"
