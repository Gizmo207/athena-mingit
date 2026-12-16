#!/usr/bin/env python3
"""athena-mingit release tooling (US-22.P9, packet 155). Standard library only.

Subcommands:
  strip <dir>                      remove everything athena/strip.txt names from an unpacked MinGit, then put
                                   athena/etc-gitconfig in place as etc/gitconfig (byte for byte)
  zip <dir> <out.zip>              deterministic zip: sorted paths, '/' separators, 1980-01-01 00:00:00, fixed
                                   attributes (a plain file, 0644), deflate level 9, no extra fields, no comment, no folders
  pin <zip> --version V --build N --release-date YYYY-MM-DD --floor V --url URL --source-url URL
                                   print the GitPin JSON Athena compiles in (every file's path, size, SHA-256)
  compare <a.zip> <b.zip> [--normalize-pe]
                                   exit 0 when both zips hold the same files with the same bytes; with
                                   --normalize-pe, PE files may differ only in the COFF TimeDateStamp and the
                                   optional header CheckSum (design rule for a non-bit-for-bit first build)
  compare-official <unpatched.zip> <official.zip>
                                   exit 0 when an unpatched lane's zip equals the official MinGit after the same
                                   strip (same file list; PE files equal after --normalize-pe rules)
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
        "files": [{"path": p.replace("/", "\\"), "size": len(b), "sha256": sha256(b)} for p, b in sorted(files.items())],
    }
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


def compare(a, b, normalize):
    fa, fb = zip_files(a), zip_files(b)
    problems = []
    for p in sorted(set(fa) | set(fb)):
        if p not in fa or p not in fb:
            problems.append("only in %s: %s" % (a if p in fa else b, p))
            continue
        x, y = fa[p], fb[p]
        if normalize:
            x, y = pe_normalized(x), pe_normalized(y)
        if x != y:
            problems.append("differs: " + p)
    return problems


def cmd_compare(a, b, normalize):
    if not normalize and sha256(open(a, "rb").read()) == sha256(open(b, "rb").read()):
        print("identical zips: " + sha256(open(a, "rb").read()))
        return 0
    problems = compare(a, b, normalize)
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
    for p in sorted(set(fo) | set(fu)):
        if p not in fo or p not in fu:
            problems.append("only in %s: %s" % ("unpatched" if p in fu else "official", p))
        elif pe_normalized(fo[p]) != pe_normalized(fu[p]):
            problems.append("differs: " + p)
    for p in problems:
        print(p)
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
    if len(argv) in (3, 4) and argv[0] == "compare":
        return cmd_compare(argv[1], argv[2], argv[3:] == ["--normalize-pe"])
    if len(argv) == 3 and argv[0] == "compare-official":
        return cmd_compare_official(argv[1], argv[2])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
