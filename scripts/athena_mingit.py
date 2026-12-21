#!/usr/bin/env python3
"""athena-mingit release tooling (US-22.P9, packet 155). Standard library only.

Subcommands:
  strip <dir>                      remove everything athena/strip.txt names from an unpacked MinGit, then put
                                   athena/etc-gitconfig in place as etc/gitconfig (byte for byte)
  zip <dir> <out.zip>              deterministic zip: sorted paths, '/' separators, 1980-01-01 00:00:00, fixed
                                   attributes (a plain file, 0644), deflate level 9, no extra fields, no comment, no folders
  pin <zip> --version V --build N --release-date YYYY-MM-DD --floor V --url URL --source-url URL
                                   print the GitPin JSON Athena compiles in (every file's path, size, SHA-256)
  compare <a.zip> <b.zip> [--zero-codeview-guid] [--normalize-pe]
                                   exit 0 when both zips hold the same files with the same bytes; with
                                   --zero-codeview-guid, PE files may differ only in the 16 GUID bytes of their
                                   CodeView RSDS records (rev 1.5; Reviewer-gated rule R2); with --normalize-pe, also
                                   in the COFF TimeDateStamp and the optional header CheckSum (design rule R1)
  compare-official <unpatched.zip> <official.zip>
                                   exit 0 when an unpatched lane's zip equals the official MinGit after the same
                                   strip: same file list, and every file equal after removing Authenticode
                                   signatures (owner decision D1, rule R3) and applying R2 and R1 to PE files
"""
import hashlib
import json
import os
import re
import struct
import sys
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIXED_TIME = (1980, 1, 1, 0, 0, 0)
MAX_FILES = 5000


def strip_rules(path=os.path.join(ROOT, "athena", "strip.txt")):
    rules = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                rules.append(re.compile(line, re.IGNORECASE))
    return rules


def stripped(rel, rules):
    return any(r.search(rel) for r in rules)


def list_files(top):
    out = []
    for d, dirs, files in os.walk(top):
        dirs.sort()
        for name in sorted(files):
            full = os.path.join(d, name)
            if os.path.islink(full):
                raise SystemExit("refusing a link: " + full)
            out.append(os.path.relpath(full, top).replace(os.sep, "/"))
    return sorted(out)


def cmd_strip(top):
    rules = strip_rules()
    removed = 0
    for rel in list_files(top):
        if stripped(rel, rules):
            os.remove(os.path.join(top, *rel.split("/")))
            removed += 1
    for d, dirs, files in os.walk(top, topdown=False):
        if d != top and not os.listdir(d):
            os.rmdir(d)
    with open(os.path.join(ROOT, "athena", "etc-gitconfig"), "rb") as f:
        config = f.read()
    os.makedirs(os.path.join(top, "etc"), exist_ok=True)
    with open(os.path.join(top, "etc", "gitconfig"), "wb") as f:
        f.write(config)
    print("removed %d files; etc/gitconfig is Athena's (%d bytes)" % (removed, len(config)))


def cmd_zip(top, out):
    files = list_files(top)
    if len(files) > MAX_FILES:
        raise SystemExit("too many files")
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for rel in files:
            info = zipfile.ZipInfo(rel, date_time=FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 0
            info.external_attr = 0o100644 << 16  # a plain file, rw-r--r--; never a link
            with open(os.path.join(top, *rel.split("/")), "rb") as f:
                z.writestr(info, f.read(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    print("%s %d files" % (out, len(files)))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def zip_files(path):
    out = {}
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            name = info.filename
            if name.startswith("/") or "\\" in name or ".." in name.split("/") or ":" in name:
                raise SystemExit("unsafe name in zip: " + name)
            out[name] = z.read(info)
    return out


def cmd_pin(zpath, a):
    data = open(zpath, "rb").read()
    files = zip_files(zpath)
    pin = {
        "version": a["--version"],
        "athenaBuild": int(a["--build"]),
        "zipUrl": a["--url"],
        "zipSize": len(data),
        "zipSha256": sha256(data),
        "upstreamReleaseDate": a["--release-date"],
        "securityFloor": a["--floor"],
        "sourceUrl": a["--source-url"],
    }
    # A11 (r1.9b): the patch series and the upstream it applies to, and the licence. Packet 160 teaches the harness
    # these four keys.
    names = sorted(n for n in os.listdir(os.path.join(ROOT, "patches")) if n.endswith(".patch"))
    series = b"".join(open(os.path.join(ROOT, "patches", n), "rb").read() for n in names)
    with open(os.path.join(ROOT, "UPSTREAM.json"), encoding="utf-8") as f:
        up = json.load(f)
    pin.update({
        "patchSeriesSha256": sha256(series),
        "upstreamTag": up["gfwTag"],
        "upstreamCommit": up["gfwCommit"],
        "licenses": ["GPL-2.0-only"],
    })
    pin.update({
        "files": [{"path": p.replace("/", "\\"), "size": len(b), "sha256": sha256(b)} for p, b in sorted(files.items())],
    })
    json.dump(pin, sys.stdout, indent=2)
    sys.stdout.write("\n")


def pe_normalized(b):
    """Zero the COFF TimeDateStamp and the optional header CheckSum of a PE file; other bytes unchanged."""
    if len(b) < 0x40 or b[:2] != b"MZ":
        return b
    off = struct.unpack_from("<I", b, 0x3C)[0]
    if off + 24 + 68 > len(b) or b[off:off + 4] != b"PE\0\0":
        return b
    m = bytearray(b)
    struct.pack_into("<I", m, off + 8, 0)
    struct.pack_into("<I", m, off + 24 + 64, 0)
    return bytes(m)


def pe_layout(b):
    """(PE header offset, data directory offset, number of data directories, sections, end of the image data) of a
    PE file, or None. Sections are (VirtualAddress, VirtualSize, PointerToRawData, SizeOfRawData). The end of the
    image data is the end of the last section's raw data or of the COFF symbol and string tables, whichever is later."""
    if len(b) < 0x40 or b[:2] != b"MZ":
        return None
    off = struct.unpack_from("<I", b, 0x3C)[0]
    if off + 24 > len(b) or b[off:off + 4] != b"PE\0\0":
        return None
    nsec, = struct.unpack_from("<H", b, off + 6)
    symptr, nsym = struct.unpack_from("<II", b, off + 12)
    optsz, = struct.unpack_from("<H", b, off + 20)
    opt = off + 24
    if optsz < 2 or opt + optsz + 40 * nsec > len(b):
        return None
    magic, = struct.unpack_from("<H", b, opt)
    dd = opt + (112 if magic == 0x20B else 96)
    if dd > opt + optsz:
        return None
    ndd = min(struct.unpack_from("<I", b, dd - 4)[0], (opt + optsz - dd) // 8)
    secs = [struct.unpack_from("<IIII", b, opt + optsz + 40 * i + 8) for i in range(nsec)]
    secs = [(va, vsz, raw, rsz) for vsz, va, rsz, raw in secs]
    end = max([raw + rsz for va, vsz, raw, rsz in secs if rsz] + [opt + optsz + 40 * nsec])
    if symptr:
        strtab = symptr + 18 * nsym
        if strtab + 4 > len(b):
            raise ValueError("COFF symbol table past the end of the file")
        end = max(end, strtab + struct.unpack_from("<I", b, strtab)[0])
    return off, dd, ndd, secs, end


def authenticode_stripped(b):
    """Rule R3 (owner decision D1, rev 1.5): remove an Authenticode signature. The certificate table (data directory
    4) must be the last thing in the file, start on an 8-byte boundary and hold exactly one WIN_CERTIFICATE (revision
    2.0, PKCS#7 signed data). The table and the zero padding (at most 7 bytes) the signer put between the image data
    and the table are cut off, and directory entry 4 is zeroed. Any other layout raises ValueError. A file without a
    signature comes back unchanged."""
    pe = pe_layout(b)
    if pe is None:
        return b
    off, dd, ndd, secs, end = pe
    if ndd <= 4:
        return b
    coff, csize = struct.unpack_from("<II", b, dd + 32)
    if coff == 0 and csize == 0:
        return b
    if coff % 8 or csize < 8 or coff + csize != len(b):
        raise ValueError("the certificate table is not the 8-aligned end of the file")
    length, rev, ctype = struct.unpack_from("<IHH", b, coff)
    if length != csize or rev != 0x0200 or ctype != 2:
        raise ValueError("the certificate table is not exactly one WIN_CERTIFICATE 2.0 PKCS#7 entry")
    pad = coff - end
    if not 0 <= pad < 8 or b[end:coff] != b"\0" * pad:
        raise ValueError("unexpected bytes between the image data and the certificate table")
    m = bytearray(b[:end])
    struct.pack_into("<II", m, dd + 32, 0, 0)
    return bytes(m)


def codeview_guid_zeroed(b):
    """Rule R2 (rev 1.5, Reviewer-gated): zero the 16 GUID bytes of every CodeView RSDS record, found through the
    debug directory (data directory 6, entries of type 2, IMAGE_DEBUG_TYPE_CODEVIEW). cv2pdb (Git for Windows builds
    with WITH_PDBS=1) takes this GUID from the new PDB that mspdb140.dll writes, a fresh GUID for every build. The
    signature 'RSDS', the age and the PDB path stay compared. Anything that does not parse raises ValueError."""
    pe = pe_layout(b)
    if pe is None:
        return b
    off, dd, ndd, secs, end = pe
    if ndd <= 6:
        return b
    rva, size = struct.unpack_from("<II", b, dd + 48)
    if rva == 0 and size == 0:
        return b
    if size == 0 or size % 28:
        raise ValueError("the debug directory size is not a multiple of 28")
    at = [raw + rva - va for va, vsz, raw, rsz in secs if va <= rva and rva + size <= va + min(vsz or rsz, rsz)]
    if len(at) != 1 or at[0] + size > len(b):
        raise ValueError("the debug directory is not inside exactly one section")
    m = bytearray(b)
    for i in range(size // 28):
        e = at[0] + 28 * i
        dtype, dsize, rawva, draw = struct.unpack_from("<IIII", b, e + 12)
        if dtype != 2:
            continue
        # A1 (r1.9b): PointerToRawData must be AddressOfRawData mapped through the section that holds it, and the
        # whole record must lie inside that section's raw data. Anything else fails closed.
        holds = [(va, raw, rsz) for va, vsz, raw, rsz in secs
                 if rsz and va <= rawva and rawva + dsize <= va + min(vsz or rsz, rsz)]
        if len(holds) != 1:
            raise ValueError("the CodeView record's AddressOfRawData is not inside exactly one section")
        hva, hraw, hrsz = holds[0]
        if draw != hraw + (rawva - hva):
            raise ValueError("the CodeView record's PointerToRawData does not match its AddressOfRawData")
        if not hraw <= draw or draw + dsize > hraw + hrsz:
            raise ValueError("the CodeView record is not inside its section's raw data")
        if dsize < 24 or draw + dsize > len(b) or b[draw:draw + 4] != b"RSDS":
            raise ValueError("a CodeView debug entry is not an RSDS record")
        m[draw + 4:draw + 20] = b"\0" * 16
    return bytes(m)


def compare(a, b, normalize, zero_guid=False):
    fa, fb = zip_files(a), zip_files(b)
    problems = []
    for p in sorted(set(fa) | set(fb)):
        if p not in fa or p not in fb:
            problems.append("only in %s: %s" % (a if p in fa else b, p))
            continue
        x, y = fa[p], fb[p]
        try:
            if zero_guid:
                x, y = codeview_guid_zeroed(x), codeview_guid_zeroed(y)
        except ValueError as e:
            problems.append("cannot apply the CodeView rule to %s: %s" % (p, e))
            continue
        if normalize:
            x, y = pe_normalized(x), pe_normalized(y)
        if x != y:
            problems.append("differs: " + p)
    return problems


def cmd_compare(a, b, normalize, zero_guid=False):
    if not normalize and not zero_guid and sha256(open(a, "rb").read()) == sha256(open(b, "rb").read()):
        print("identical zips: " + sha256(open(a, "rb").read()))
        return 0
    problems = compare(a, b, normalize, zero_guid)
    for p in problems:
        print(p)
    print("%d difference(s)" % len(problems))
    return 1 if problems else 0


def cmd_compare_official(unpatched, official):
    rules = strip_rules()
    fo = {p: v for p, v in zip_files(official).items() if not stripped(p, rules)}
    fu = zip_files(unpatched)
    fo["etc/gitconfig"] = fu.get("etc/gitconfig", b"")
    problems = []
    signed = guids = 0
    for p in sorted(set(fo) | set(fu)):
        if p not in fo or p not in fu:
            problems.append("only in %s: %s" % ("unpatched" if p in fu else "official", p))
            continue
        try:
            x, y = authenticode_stripped(fo[p]), authenticode_stripped(fu[p])
            signed += (x != fo[p]) + (y != fu[p])
            x2, y2 = codeview_guid_zeroed(x), codeview_guid_zeroed(y)
            guids += (x2 != x) + (y2 != y)
            x, y = x2, y2
        except ValueError as e:
            problems.append("cannot apply rule R3 or R2 to %s: %s" % (p, e))
            continue
        if pe_normalized(x) != pe_normalized(y):
            problems.append("differs: " + p)
    for p in problems:
        print(p)
    print("rule: R3 (Authenticode signature removed), then R2 (CodeView RSDS GUID zeroed) and R1 (PE TimeDateStamp and "
          "CheckSum zeroed), the same on both sides")
    print("Authenticode signatures removed: %d" % signed)
    print("CodeView GUIDs zeroed: %d" % guids)
    print("%d difference(s) between the unpatched build and the official MinGit" % len(problems))
    return 1 if problems else 0


def main(argv):
    if len(argv) >= 2 and argv[0] == "strip":
        return cmd_strip(argv[1]) or 0
    if len(argv) == 3 and argv[0] == "zip":
        return cmd_zip(argv[1], argv[2]) or 0
    if len(argv) >= 2 and argv[0] == "pin":
        keys = ["--version", "--build", "--release-date", "--floor", "--url", "--source-url"]
        a = dict(zip(argv[2::2], argv[3::2]))
        if sorted(a) != sorted(keys):
            raise SystemExit("pin needs " + " ".join(keys))
        return cmd_pin(argv[1], a) or 0
    flags = argv[3:]
    if len(argv) >= 3 and argv[0] == "compare" and len(set(flags)) == len(flags) and \
            set(flags) <= {"--normalize-pe", "--zero-codeview-guid"}:
        return cmd_compare(argv[1], argv[2], "--normalize-pe" in flags, "--zero-codeview-guid" in flags)
    if len(argv) == 3 and argv[0] == "compare-official":
        return cmd_compare_official(argv[1], argv[2])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
