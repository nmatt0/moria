#!/usr/bin/env python3
"""Extracted entries keep the modification time stored in the source (issue #83).

Before this, every file, directory and symlink moria wrote carried the time of
extraction, so the on-flash timestamps (build date, late-patched files) were
lost. SafeRoot now queues each entry's source timestamp and applies them all,
deepest path first, after the whole recursive run, so neither writing children
into a directory nor the recursive pass reading a produced file disturbs them.

This checks, with fixtures built here from the stdlib:
  1. zip: Info-ZIP extended-timestamp extra (UTC) wins; NTFS extra (100 ns
     FILETIME) is used; DOS-only entries are read as UTC.
     Files, directories and symlinks.
  2. tar: ustar header mtime, and pax mtime with nanoseconds and a pre-1970
     (negative) value.
  3. cpio newc: header mtime on files, directories and symlinks.
  4. Recursion: a directory holding a nested archive keeps its time after the
     recursive pass writes <file>.extracted/ into it, and the nested archive's
     own entries are stamped. atime equals mtime on the outputs.
  5. Filesystems built from a timestamped tree by the real maker tools
     (squashfs, ext4, jffs2, ubifs, erofs, f2fs, xfs, btrfs, iso9660, FAT, CAB,
     yaffs2; NTFS, HFS+, exFAT, NILFS2 via a loop mount): every entry matches
     the source. Each self-skips when its tool or mount privilege is missing.

moria itself always runs under a non-UTC zone with DST (Newfoundland, -3:30)
while the maker tools run under UTC, so a host-zone dependence anywhere
(zone-less DOS times in zip/FAT/CAB/exFAT are read as UTC) shows up as an
offset.
  6. reiserfs (v2 and v1 stat data) from the in-repo synthetic builder.

Run: python3 tests/test_mtime.py [path/to/moria]
"""
import glob
import io
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
MORIA = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "build", "moria")
ENV = dict(os.environ, TZ="UTC")  # maker tools
# moria: POSIX TZ string, so it needs no tzdata. A dependence on the host zone
# moves times by 3.5 h (2.5 h in DST).
MORIA_ENV = dict(os.environ, TZ="NST3:30NDT,M3.2.0,M11.1.0")

fails = []


def check(cond, msg):
    if not cond:
        fails.append(msg)


def extract(path, outdir):
    subprocess.run([MORIA, "-e", path, "-C", outdir], capture_output=True, timeout=300,
                   env=MORIA_ENV, check=False)


def mtime_ns(path):
    return os.lstat(path).st_mtime_ns


def expect(path, sec, nsec=0, label=""):
    want = sec * 1_000_000_000 + nsec
    if not os.path.lexists(path):
        fails.append(f"{label}: missing {path}")
        return
    st = os.lstat(path)
    check(st.st_mtime_ns == want,
          f"{label}: {os.path.basename(path)} mtime {st.st_mtime_ns} != {want}")
    check(st.st_atime_ns == want,
          f"{label}: {os.path.basename(path)} atime {st.st_atime_ns} != {want}")


T_DIR = 1500000000      # 2017-07-14
T_FILE = 1577934245     # 2020-01-02 03:04:05 UTC
T_LINK = 1551675967     # 2019-03-04 05:06:07 UTC
T_SUB = 1531041011      # 2018-07-08 09:10:11 UTC


# --- 1. zip ------------------------------------------------------------------
def zip_case(tmp):
    def ut(sec):  # Info-ZIP extended timestamp, mtime only
        return struct.pack("<HHBi", 0x5455, 5, 1, sec)

    def ntfs(sec, hundred_ns=0):
        ticks = (sec + 11644473600) * 10_000_000 + hundred_ns
        body = struct.pack("<IHHQQQ", 0, 1, 24, ticks, ticks, ticks)
        return struct.pack("<HH", 0x000A, len(body)) + body

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        # DOS fields deliberately disagree with the extra, so the extra must win.
        zi = zipfile.ZipInfo("ut.txt", date_time=(1999, 9, 9, 9, 9, 8))
        zi.extra = ut(T_FILE)
        z.writestr(zi, b"ut\n")
        zi = zipfile.ZipInfo("nt.txt", date_time=(1999, 9, 9, 9, 9, 8))
        zi.extra = ntfs(T_SUB, 1234567)
        z.writestr(zi, b"nt\n")
        zi = zipfile.ZipInfo("dos.txt", date_time=(2010, 6, 7, 8, 9, 10))
        z.writestr(zi, b"dos\n")
        zi = zipfile.ZipInfo("d/", date_time=(1999, 9, 9, 9, 9, 8))
        zi.extra = ut(T_DIR)
        zi.external_attr = (0o40755 << 16) | 0x10
        z.writestr(zi, b"")
        zi = zipfile.ZipInfo("d/link", date_time=(1999, 9, 9, 9, 9, 8))
        zi.extra = ut(T_LINK)
        zi.external_attr = 0o120777 << 16
        z.writestr(zi, b"../ut.txt")
    p = os.path.join(tmp, "t.zip")
    with open(p, "wb") as f:
        f.write(buf.getvalue())
    out = os.path.join(tmp, "zip.out")
    extract(p, out)
    root = os.path.join(out, "0x0-zip")
    expect(os.path.join(root, "ut.txt"), T_FILE, label="zip UT extra")
    expect(os.path.join(root, "nt.txt"), T_SUB, 123456700, label="zip NTFS extra")
    expect(os.path.join(root, "dos.txt"), 1275898150, label="zip DOS (read as UTC)")
    expect(os.path.join(root, "d"), T_DIR, label="zip dir")
    check(os.path.islink(os.path.join(root, "d", "link")), "zip: symlink not created")
    expect(os.path.join(root, "d", "link"), T_LINK, label="zip symlink")


# --- 2. tar ------------------------------------------------------------------
def tar_case(tmp):
    for fmt, name in ((tarfile.USTAR_FORMAT, "ustar"), (tarfile.PAX_FORMAT, "pax")):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=fmt) as t:
            d = tarfile.TarInfo("d")
            d.type = tarfile.DIRTYPE
            d.mode = 0o755
            d.mtime = T_DIR
            t.addfile(d)
            fi = tarfile.TarInfo("d/f.txt")
            data = b"hello\n"
            fi.size = len(data)
            fi.mtime = T_FILE + 0.25 if fmt == tarfile.PAX_FORMAT else T_FILE
            t.addfile(fi, io.BytesIO(data))
            ln = tarfile.TarInfo("d/link")
            ln.type = tarfile.SYMTYPE
            ln.linkname = "f.txt"
            ln.mtime = T_LINK
            t.addfile(ln)
            if fmt == tarfile.PAX_FORMAT:
                old = tarfile.TarInfo("old.txt")
                old.size = 1
                old.mtime = -1.5  # 1969-12-31 23:59:58.5
                t.addfile(old, io.BytesIO(b"x"))
        p = os.path.join(tmp, f"{name}.tar")
        with open(p, "wb") as f:
            f.write(buf.getvalue())
        out = os.path.join(tmp, f"{name}.out")
        extract(p, out)
        root = os.path.join(out, "0x0-tar")
        if fmt == tarfile.PAX_FORMAT:
            expect(os.path.join(root, "d", "f.txt"), T_FILE, 250000000, label="tar pax nsec")
            expect(os.path.join(root, "old.txt"), -2, 500000000, label="tar pax pre-1970")
        else:
            expect(os.path.join(root, "d", "f.txt"), T_FILE, label="tar ustar")
        expect(os.path.join(root, "d"), T_DIR, label=f"tar {name} dir")
        expect(os.path.join(root, "d", "link"), T_LINK, label=f"tar {name} symlink")


# --- 3. cpio newc --------------------------------------------------------------
def cpio_entry(name, mode, mtime, data=b""):
    nb = name.encode() + b"\x00"
    hdr = b"070701" + b"".join(b"%08X" % v for v in (
        0, mode, 0, 0, 1, mtime, len(data), 0, 0, 0, 0, len(nb), 0))
    rec = hdr + nb
    rec += b"\x00" * (-len(rec) % 4)
    rec += data + b"\x00" * (-len(data) % 4)
    return rec


def cpio_case(tmp):
    blob = (cpio_entry("d", 0o40755, T_DIR) +
            cpio_entry("d/f.txt", 0o100644, T_FILE, b"hi\n") +
            cpio_entry("d/link", 0o120777, T_LINK, b"f.txt") +
            cpio_entry("TRAILER!!!", 0, 0))
    p = os.path.join(tmp, "t.cpio")
    with open(p, "wb") as f:
        f.write(blob)
    out = os.path.join(tmp, "cpio.out")
    extract(p, out)
    root = os.path.join(out, "0x0-cpio")
    expect(os.path.join(root, "d"), T_DIR, label="cpio dir")
    expect(os.path.join(root, "d", "f.txt"), T_FILE, label="cpio file")
    expect(os.path.join(root, "d", "link"), T_LINK, label="cpio symlink")


# --- 4. recursion: a tar inside a zip directory ------------------------------
def nested_case(tmp):
    inner = io.BytesIO()
    with tarfile.open(fileobj=inner, mode="w", format=tarfile.USTAR_FORMAT) as t:
        fi = tarfile.TarInfo("deep.txt")
        data = b"deep\n" * 200
        fi.size = len(data)
        fi.mtime = T_LINK
        t.addfile(fi, io.BytesIO(data))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        zi = zipfile.ZipInfo("d/", date_time=(2001, 1, 1, 0, 0, 0))
        zi.external_attr = (0o40755 << 16) | 0x10
        zi.extra = struct.pack("<HHBi", 0x5455, 5, 1, T_DIR)
        z.writestr(zi, b"")
        zi = zipfile.ZipInfo("d/inner.tar", date_time=(2001, 1, 1, 0, 0, 0))
        zi.extra = struct.pack("<HHBi", 0x5455, 5, 1, T_FILE)
        z.writestr(zi, inner.getvalue())
    p = os.path.join(tmp, "nest.zip")
    with open(p, "wb") as f:
        f.write(buf.getvalue())
    out = os.path.join(tmp, "nest.out")
    extract(p, out)
    d = os.path.join(out, "0x0-zip", "d")
    check(os.path.isdir(os.path.join(d, "inner.tar.extracted")),
          "nested: inner tar was not recursively extracted")
    expect(d, T_DIR, label="nested: parent dir after recursion")
    expect(os.path.join(d, "inner.tar"), T_FILE, label="nested: archive read by recursion")
    expect(os.path.join(d, "inner.tar.extracted", "0x0-tar", "deep.txt"), T_LINK,
           label="nested: inner entry")


# --- 5. filesystems built by the real maker tools -----------------------------
def build_tree(src):
    os.makedirs(os.path.join(src, "sub"))
    with open(os.path.join(src, "a.txt"), "w") as f:
        f.write("a\n")
    with open(os.path.join(src, "sub", "b.txt"), "w") as f:
        f.write("b\n")
    os.symlink("a.txt", os.path.join(src, "link"))
    os.utime(os.path.join(src, "a.txt"), (T_FILE, T_FILE))
    os.utime(os.path.join(src, "sub", "b.txt"), (T_SUB, T_SUB))
    os.utime(os.path.join(src, "sub"), (T_SUB, T_SUB))
    os.utime(os.path.join(src, "link"), (T_LINK, T_LINK), follow_symlinks=False)


def run_ok(cmd, **kw):
    try:
        return subprocess.run(cmd, capture_output=True, timeout=180, env=ENV, **kw).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def mounted_copy(img, fstype, src, mnt):
    """Populate `img` by loop-mounting it and copying `src` in. Needs mount
    privilege and the kernel driver; returns False (caller skips) otherwise."""
    os.makedirs(mnt, exist_ok=True)
    if not run_ok(["mount", "-t", fstype, "-o", "loop", img, mnt]):
        return False
    try:
        # cp exits non-zero on entries the fs can't hold (symlinks on exFAT/NTFS
        # via some drivers); only the copied regular file has to land.
        run_ok(["cp", "-a", "--no-preserve=ownership", src + "/.", mnt + "/"])
        ok = os.path.isfile(os.path.join(mnt, "a.txt"))
    finally:
        run_ok(["umount", mnt])
    return ok


ALL = ("a.txt", "sub", "sub/b.txt", "link")
NOLINK = ("a.txt", "sub", "sub/b.txt")


def fs_case(tmp):
    src = os.path.join(tmp, "tree")
    build_tree(src)
    mnt = os.path.join(tmp, "mnt")

    def mk(img, *cmds):
        return all(run_ok(c) for c in cmds)

    def mounted(mkfs, fstype, size="32M"):
        def build(img):
            return (run_ok(["truncate", "-s", size, img]) and run_ok(mkfs + [img]) and
                    mounted_copy(img, fstype, src, mnt))
        return build

    # (label, output-dir type, required tool, builder, entries checked, even-second rounding)
    cases = [
        ("squashfs", "squashfs", "mksquashfs",
         lambda img: mk(img, ["mksquashfs", src, img, "-noappend", "-quiet"]), ALL, False),
        ("ext4", "ext", "mkfs.ext4",
         lambda img: mk(img, ["mkfs.ext4", "-q", "-F", "-I", "256", "-d", src, img, "4M"]), ALL, False),
        ("jffs2", "jffs2", "mkfs.jffs2",
         lambda img: mk(img, ["mkfs.jffs2", "-r", src, "-o", img, "-e", "0x10000"]), ALL, False),
        ("ubifs", "ubifs", "mkfs.ubifs",
         lambda img: mk(img, ["mkfs.ubifs", "-r", src, "-m", "2048", "-e", "129024", "-c", "64",
                              "-o", img]), ALL, False),
        ("erofs", "erofs", "mkfs.erofs", lambda img: mk(img, ["mkfs.erofs", img, src]), ALL, False),
        ("erofs-extended", "erofs", "mkfs.erofs",
         lambda img: mk(img, ["mkfs.erofs", "-Eforce-inode-extended", img, src]), ALL, False),
        ("f2fs", "f2fs", "sload.f2fs",
         lambda img: mk(img, ["truncate", "-s", "64M", img], ["mkfs.f2fs", "-q", img],
                        ["sload.f2fs", "-f", src, "-t", "/", img]), ALL, False),
        ("xfs", "xfs", "mkfs.xfs",
         lambda img: mk(img, ["truncate", "-s", "300M", img],
                        ["mkfs.xfs", "-q", "-f", "-p", src + ",atime=0", img]), ALL, False),
        ("xfs-nobigtime", "xfs", "mkfs.xfs",
         lambda img: mk(img, ["truncate", "-s", "300M", img],
                        ["mkfs.xfs", "-q", "-f", "-m", "bigtime=0", "-p", src, img]), ALL, False),
        ("btrfs", "btrfs", "mkfs.btrfs",
         lambda img: mk(img, ["truncate", "-s", "128M", img],
                        ["mkfs.btrfs", "-q", "-f", "--rootdir", src, img]), ALL, False),
        ("iso9660-rr", "iso9660", "xorriso",
         lambda img: mk(img, ["xorriso", "-as", "mkisofs", "-R", "-o", img, src]), ALL, False),
        ("iso9660-plain", "iso9660", "xorriso",
         lambda img: mk(img, ["xorriso", "-as", "mkisofs", "-o", img, src]), ("a.txt", "sub"), False),
        # mtools writes DOS local time, so mcopy runs under TZ=UTC; moria reads UTC.
        ("fat", "fat", "mcopy",
         lambda img: mk(img, ["truncate", "-s", "16M", img], ["mkfs.vfat", img],
                        ["mcopy", "-m", "-s", "-i", img, os.path.join(src, "a.txt"),
                         os.path.join(src, "sub"), "::/"]), NOLINK, True),
        # gcab writes the DOS time in UTC. Cabinets hold no directory entries.
        ("cab", "cab", "gcab",
         lambda img: run_ok(["gcab", "-c", img, "a.txt", "sub/b.txt"], cwd=src),
         ("a.txt", "sub/b.txt"), True),
        ("yaffs2", "yaffs2", "mkyaffs2",
         lambda img: mk(img, ["mkyaffs2", "-p", "2048", "-s", "64", src, img]), ALL, False),
        ("ntfs", "ntfs_filesystem", "mkfs.ntfs",
         mounted(["mkfs.ntfs", "-q", "-F", "-f"], "ntfs3"), NOLINK, False),
        ("hfsplus", "hfsplus", "mkfs.hfsplus", mounted(["mkfs.hfsplus"], "hfsplus"), ALL, False),
        ("exfat", "exfat", "mkfs.exfat", mounted(["mkfs.exfat"], "exfat"), NOLINK, False),
        ("nilfs2", "nilfs2", "mkfs.nilfs2", mounted(["mkfs.nilfs2", "-q", "-B", "16"], "nilfs2"),
         ALL, False),
    ]
    for label, typ, tool, build, entries, round2 in cases:
        if not shutil.which(tool):
            print(f"  skip {label}: {tool} not installed")
            continue
        img = os.path.join(tmp, f"{label}.img")
        if not build(img):
            print(f"  skip {label}: could not build the image (tool failed or no mount privilege)")
            continue
        out = os.path.join(tmp, f"{label}.out")
        extract(img, out)
        root = os.path.join(out, f"0x0-{typ}")
        before = len(fails)
        for rel in entries:
            want = mtime_ns(os.path.join(src, rel)) // 1_000_000_000
            if round2:
                want -= want % 2
            expect(os.path.join(root, rel), want, label=label)
        print(f"  {'ok  ' if len(fails) == before else 'FAIL'} {label}")


# --- 6. reiserfs (no populate-from-dir mkfs, kernel driver gone): synth ------
def reiserfs_case(tmp):
    sys.path.insert(0, HERE)
    import mkreiserfs_synth as M  # noqa: E402
    for label, builder, entries in (
            ("reiserfs-3.6", M.build_36, {"": 2, "small.txt": 3, "link": 6, "sub": 7,
                                          "sub/nested.txt": 8}),
            ("reiserfs-3.5", M.build_35, {"": 2, "file.txt": 3, "d": 4, "d/inner.bin": 5})):
        p = os.path.join(tmp, f"{label}.img")
        with open(p, "wb") as f:
            f.write(builder()[0])
        out = os.path.join(tmp, f"{label}.out")
        extract(p, out)
        # Superblock at 64 KiB (3.6) or 8 KiB (3.5), so the output dir name varies.
        roots = glob.glob(os.path.join(out, "0x*-reiserfs"))
        root = roots[0] if roots else os.path.join(out, "0x?-reiserfs")
        for rel, oid in entries.items():
            expect(os.path.join(root, rel) if rel else root, M.obj_mtime(oid), label=label)


def main():
    if not os.path.exists(MORIA):
        print(f"moria binary not found: {MORIA}")
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        zip_case(tmp)
        tar_case(tmp)
        cpio_case(tmp)
        nested_case(tmp)
        fs_case(tmp)
        reiserfs_case(tmp)
    print("-" * 60)
    if fails:
        for m in fails:
            print("FAIL:", m)
        return 1
    print("PASS: extracted entries keep their source modification times")
    return 0


if __name__ == "__main__":
    sys.exit(main())
