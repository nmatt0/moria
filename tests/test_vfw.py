#!/usr/bin/env python3
"""VFW firmware container extraction regression.

Builds synthetic VFW containers with known payloads and CRC-32 checksums,
runs `moria -e`, and asserts the payload round-trips byte-for-byte with the
correct output filename and status. Self-contained; no external tools. Exit
nonzero on any failure.
"""
import json
import os
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
MORIA = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "build", "moria")


def build_vfw(magic, payload):
    """Build a VFW container: 8-byte magic + u32 LE payload_size + u32 LE CRC-32 + payload."""
    assert len(magic) == 8
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    return magic + struct.pack("<II", len(payload), crc) + payload


def run(vfw_bytes, expect_name, expect_payload, tag):
    with tempfile.TemporaryDirectory() as tmp:
        p = os.path.join(tmp, "fw.vfw")
        with open(p, "wb") as f:
            f.write(vfw_bytes)
        outdir = os.path.join(tmp, "out")
        r = subprocess.run([MORIA, "-e", "-j", p, "-C", outdir], capture_output=True, timeout=60)
        if r.returncode != 0:
            print(f"FAIL[{tag}]: moria exited", r.returncode, r.stderr.decode(errors="replace"))
            return 1
        j = json.loads(r.stdout)
        ex = [e for e in j.get("extraction", {}).get("extracted", []) if e.get("type") == "vfw"]
        if not ex:
            print(f"FAIL[{tag}]: no vfw extraction in output")
            return 1
        e = ex[0]
        fails = []
        if e.get("status") != "ok":
            fails.append(f"status={e.get('status')} (want ok); warnings={e.get('warnings')}")
        if e.get("files") != 1:
            fails.append(f"files={e.get('files')} (want 1)")
        root = os.path.join(outdir, e["root"])
        fp = os.path.join(root, expect_name)
        if not os.path.exists(fp):
            fails.append(f"missing {expect_name}")
        else:
            got = open(fp, "rb").read()
            if got != expect_payload:
                fails.append(f"{expect_name}: {len(got)} bytes, want {len(expect_payload)} (content mismatch)")
        if fails:
            for m in fails:
                print(f"  FAIL[{tag}]:", m)
            return 1
        print(f"  PASS  VFW {tag}: payload round-trip ok")
        return 0


def test_identify(vfw_bytes, expect_tier, tag):
    """Run moria in identify-only mode and check tier + type."""
    with tempfile.TemporaryDirectory() as tmp:
        p = os.path.join(tmp, "fw.vfw")
        with open(p, "wb") as f:
            f.write(vfw_bytes)
        r = subprocess.run([MORIA, "-j", p], capture_output=True, timeout=60)
        if r.returncode != 0:
            print(f"FAIL[{tag}]: moria exited", r.returncode, r.stderr.decode(errors="replace"))
            return 1
        j = json.loads(r.stdout)
        findings = j.get("findings", [])
        vfw_findings = [f for f in findings if f.get("type") == "vfw"]
        if not vfw_findings:
            print(f"FAIL[{tag}]: no vfw finding")
            return 1
        f = vfw_findings[0]
        if f.get("confidence_tier") != expect_tier:
            print(f"FAIL[{tag}]: tier={f.get('confidence_tier')} (want {expect_tier})")
            return 1
        print(f"  PASS  VFW {tag}: tier={expect_tier}")
        return 0


def test_rejected(blob, tag):
    """Run moria identify-only and assert NO vfw finding is reported.

    The "VFW" magic is only three bytes, so a bare header match with no CRC
    agreement must not surface. Guards against the false positives the old
    `structural` tier produced (e.g. a "VFW" at offset 1 of unrelated flash)."""
    with tempfile.TemporaryDirectory() as tmp:
        p = os.path.join(tmp, "blob.bin")
        with open(p, "wb") as f:
            f.write(blob)
        r = subprocess.run([MORIA, "-j", p], capture_output=True, timeout=60)
        if r.returncode != 0:
            print(f"FAIL[{tag}]: moria exited", r.returncode, r.stderr.decode(errors="replace"))
            return 1
        j = json.loads(r.stdout)
        vfw_findings = [f for f in j.get("findings", []) if f.get("type") == "vfw"]
        if vfw_findings:
            print(f"FAIL[{tag}]: vfw finding reported (tier={vfw_findings[0].get('confidence_tier')}) "
                  f"— should have been rejected")
            return 1
        print(f"  PASS  VFW {tag}: correctly rejected (no finding)")
        return 0


def main():
    rc = 0

    # MCU payload: component "MCU", variant "F1"
    mcu_payload = bytes((i * 7 + 3) & 0xFF for i in range(512))
    rc |= run(build_vfw(b"VFWMCUF1", mcu_payload), "MCU_F1.bin", mcu_payload, "mcu")

    # BLE payload: component "BLE", variant "F1"
    ble_payload = bytes((i * 13 + 1) & 0xFF for i in range(256))
    rc |= run(build_vfw(b"VFWBLEF1", ble_payload), "BLE_F1.bin", ble_payload, "ble")

    # GPS payload: component "GPS", variant "D2"
    gps_payload = bytes((i * 31 + 5) & 0xFF for i in range(1024))
    rc |= run(build_vfw(b"VFWGPSD2", gps_payload), "GPS_D2.bin", gps_payload, "gps")

    # Identification tiers: verified (good CRC), consistent (bad CRC, exact EOF,
    # known component).
    rc |= test_identify(build_vfw(b"VFWMCUF1", mcu_payload), "verified", "id-verified")

    bad_crc = b"VFWMCUF1" + struct.pack("<II", len(mcu_payload), 0xDEADBEEF) + mcu_payload
    rc |= test_identify(bad_crc, "consistent", "id-consistent")

    # CRC-32 is the sovereign gate: a good CRC identifies even when the component
    # is not one of the four known classes (forward-compat with new component
    # types). A 32-bit CRC match on non-VFW data is a ~2^-32 coincidence.
    rc |= test_identify(build_vfw(b"VFWZZZ99", mcu_payload), "verified", "id-verified-unknown-comp")

    # Rejection cases — the old `structural` tier produced false positives here.
    # 1. Bad CRC and payload does NOT span to EOF (trailing junk). Known component
    #    MCU is not enough without the CRC or an exact EOF span.
    rc |= test_rejected(bad_crc + b"\xff" * 200, "reject-nonspan")

    # 2. Bad CRC, spans to EOF, but an UNKNOWN component class -> rejected.
    unknown = b"VFWZZZ99" + struct.pack("<II", len(mcu_payload), 0xDEADBEEF) + mcu_payload
    rc |= test_rejected(unknown, "reject-unknown-comp")

    # 3. Regression for a "VFW" embedded at offset 1 of an unrelated blob. The
    #    header ("DVFWU...", with a plausible payload_size=0x10000 behind it) is a
    #    layout the old `structural` tier wrongly reported. Component (0x55 0xbb
    #    0x67) is not a known class and nothing spans to EOF, so it must be rejected.
    fp_blob = bytes.fromhex("4456465755bb67bd0000000100000001") + b"\x00" * 200000
    rc |= test_rejected(fp_blob, "reject-embedded-offset1")

    # Non-printable component/variant with a GOOD CRC: still verified (CRC gate),
    # and payload_name falls back to "payload.bin".
    binmagic_payload = bytes((i * 41 + 9) & 0xFF for i in range(128))
    rc |= run(build_vfw(b"VFW\x00\x01\x02\x80\xff", binmagic_payload),
              "payload.bin", binmagic_payload, "binary-magic")

    if rc == 0:
        print("PASS")
    return rc


if __name__ == "__main__":
    sys.exit(main())
