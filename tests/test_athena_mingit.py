"""Unit tests of scripts/athena_mingit.py (US-22.P9, packet 155). Standard library only."""
import io
import json
import os
import struct
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import athena_mingit as am  # noqa: E402


def pe(stamp, checksum, body=b"code"):
    b = bytearray(0x40 + 24 + 96 + len(body))
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x40)
    b[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<I", b, 0x40 + 8, stamp)
    struct.pack_into("<I", b, 0x40 + 24 + 64, checksum)
    b[-len(body):] = body
    return bytes(b)


def pe_image(guid=b"G" * 16, age=1, code=b"code", signed=False, symbols=False):
    """A PE32+ file like cv2pdb's output: .text, then a .debug section holding the debug directory (one CodeView entry)
    and its RSDS record (GUID, age, PDB path); optionally a COFF symbol table and an Authenticode certificate table."""
    opt = 0x40 + 24
    secs = opt + 240
    b = bytearray(0x600)
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x40)
    b[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHI", b, 0x44, 0x8664, 2, 0x692B8900)
    struct.pack_into("<H", b, 0x40 + 20, 240)
    struct.pack_into("<H", b, opt, 0x20B)
    struct.pack_into("<I", b, opt + 108, 16)
    for i, (name, va, raw, vsz) in enumerate([(b".text", 0x1000, 0x200, 0x200), (b".debug", 0x2000, 0x400, 0x9C)]):
        s0 = secs + 40 * i
        b[s0:s0 + len(name)] = name
        struct.pack_into("<IIII", b, s0 + 8, vsz, va, 0x200, raw)
    b[0x200:0x200 + len(code)] = code
    struct.pack_into("<II", b, opt + 112 + 6 * 8, 0x2000, 28)
    struct.pack_into("<IIIIII", b, 0x400 + 4, 0, 0, 2, 24 + 9, 0x201C, 0x41C)
    b[0x41C:0x420] = b"RSDS"
    b[0x420:0x430] = guid
    struct.pack_into("<I", b, 0x430, age)
    b[0x434:0x43D] = b"x\\git.pdb"
    if symbols:
        struct.pack_into("<II", b, 0x40 + 12, len(b), 1)
        b += b"sym".ljust(18, b"\0") + struct.pack("<I", 4 + 3)
        b += b"abc"
    if signed:
        start = (len(b) + 7) // 8 * 8
        b += b"\0" * (start - len(b))
        cert = struct.pack("<IHH", 8 + 24, 0x0200, 2) + b"P" * 24
        struct.pack_into("<II", b, opt + 112 + 4 * 8, start, len(cert))
        b += cert
    return bytes(b)


def tree(top, extra=None):
    files = {
        "cmd/git.exe": pe(1, 2),
        "ucrt64/bin/git.exe": pe(3, 4),
        "ucrt64/bin/scalar.exe": b"x",
        "ucrt64/bin/git-credential-manager.exe": b"x",
        "ucrt64/bin/libbrotlicommon.dll": b"x",
        "usr/bin/sh.exe": b"x",
        "etc/gitconfig": b"[include]\n\tpath = C:/x\n",
        "etc/profile": b"x",
        "etc/gitattributes": b"*.doc diff=astextplain\n",
        "etc/fstab": b"x",
    }
    files.update(extra or {})
    for rel, data in files.items():
        p = os.path.join(top, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)


def quiet(fn, *a):
    with redirect_stdout(io.StringIO()) as out:
        r = fn(*a)
    return r, out.getvalue()


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_strip_removes_the_listed_parts_and_writes_athenas_config(self):
        top = os.path.join(self.d, "m")
        tree(top)
        quiet(am.cmd_strip, top)
        self.assertEqual(am.list_files(top), ["cmd/git.exe", "etc/fstab", "etc/gitconfig", "ucrt64/bin/git.exe"])
        with open(os.path.join(top, "etc", "gitconfig"), "rb") as f:
            self.assertEqual(f.read(), b"[core]\n\tautocrlf = true\n\tsymlinks = false\n")
        self.assertFalse(os.path.exists(os.path.join(top, "usr")))

    def test_zip_is_deterministic_whatever_the_file_times(self):
        a, b = os.path.join(self.d, "a"), os.path.join(self.d, "b")
        tree(a)
        tree(b)
        os.utime(os.path.join(b, "cmd", "git.exe"), (1e9, 1e9))
        quiet(am.cmd_zip, a, os.path.join(self.d, "a.zip"))
        quiet(am.cmd_zip, b, os.path.join(self.d, "b.zip"))
        self.assertEqual(open(os.path.join(self.d, "a.zip"), "rb").read(), open(os.path.join(self.d, "b.zip"), "rb").read())
        with zipfile.ZipFile(os.path.join(self.d, "a.zip")) as z:
            infos = z.infolist()
            self.assertEqual([i.filename for i in infos], sorted(i.filename for i in infos))
            self.assertTrue(all(i.date_time == (1980, 1, 1, 0, 0, 0) and i.external_attr == 0o100644 << 16 and not i.is_dir() for i in infos))

    def test_pin_lists_every_file_with_windows_paths(self):
        top = os.path.join(self.d, "m")
        tree(top)
        quiet(am.cmd_strip, top)
        z = os.path.join(self.d, "m.zip")
        quiet(am.cmd_zip, top, z)
        args = {"--version": "2.56.1.windows.2", "--build": "1", "--release-date": "2026-11-30", "--floor": "2.56.1.windows.2", "--url": "https://github.com/o/athena-mingit/releases/download/t/m.zip", "--source-url": "https://github.com/o/athena-mingit"}
        _, out = quiet(am.cmd_pin, z, args)
        pin = json.loads(out)
        self.assertEqual(pin["zipSize"], os.path.getsize(z))
        self.assertEqual([f["path"] for f in pin["files"]], ["cmd\\git.exe", "etc\\fstab", "etc\\gitconfig", "ucrt64\\bin\\git.exe"])
        self.assertEqual(pin["athenaBuild"], 1)

    def test_pe_normalization_zeroes_only_the_timestamp_and_checksum(self):
        self.assertEqual(am.pe_normalized(pe(1, 2)), am.pe_normalized(pe(9, 8)))
        self.assertNotEqual(am.pe_normalized(pe(1, 2, b"aaaa")), am.pe_normalized(pe(1, 2, b"bbbb")))
        self.assertEqual(am.pe_normalized(b"not a pe"), b"not a pe")

    def test_compare_needs_identical_bytes_or_the_pe_rule(self):
        a, b = os.path.join(self.d, "a"), os.path.join(self.d, "b")
        tree(a)
        tree(b, {"cmd/git.exe": pe(7, 7)})
        quiet(am.cmd_zip, a, os.path.join(self.d, "a.zip"))
        quiet(am.cmd_zip, b, os.path.join(self.d, "b.zip"))
        self.assertEqual(quiet(am.cmd_compare, os.path.join(self.d, "a.zip"), os.path.join(self.d, "b.zip"), False)[0], 1)
        self.assertEqual(quiet(am.cmd_compare, os.path.join(self.d, "a.zip"), os.path.join(self.d, "b.zip"), True)[0], 0)
        c = os.path.join(self.d, "c")
        tree(c, {"ucrt64/bin/extra.dll": b"x"})
        quiet(am.cmd_zip, c, os.path.join(self.d, "c.zip"))
        self.assertEqual(quiet(am.cmd_compare, os.path.join(self.d, "a.zip"), os.path.join(self.d, "c.zip"), True)[0], 1)

    def test_compare_official_strips_the_official_zip_the_same_way(self):
        off = os.path.join(self.d, "official")
        tree(off)
        quiet(am.cmd_zip, off, os.path.join(self.d, "official.zip"))
        un = os.path.join(self.d, "un")
        tree(un, {"cmd/git.exe": pe(5, 6)})
        quiet(am.cmd_strip, un)
        quiet(am.cmd_zip, un, os.path.join(self.d, "un.zip"))
        self.assertEqual(quiet(am.cmd_compare_official, os.path.join(self.d, "un.zip"), os.path.join(self.d, "official.zip"))[0], 0)
        bad = os.path.join(self.d, "bad")
        tree(bad, {"ucrt64/bin/git.exe": pe(3, 4, b"evil")})
        quiet(am.cmd_strip, bad)
        quiet(am.cmd_zip, bad, os.path.join(self.d, "bad.zip"))
        self.assertEqual(quiet(am.cmd_compare_official, os.path.join(self.d, "bad.zip"), os.path.join(self.d, "official.zip"))[0], 1)

    def test_codeview_rule_zeroes_only_the_16_guid_bytes(self):
        a, b = pe_image(guid=b"A" * 16), pe_image(guid=b"B" * 16)
        self.assertNotEqual(a, b)
        self.assertEqual(am.codeview_guid_zeroed(a), am.codeview_guid_zeroed(b))
        changed = [i for i in range(len(a)) if am.codeview_guid_zeroed(a)[i] != a[i]]
        self.assertEqual(changed, list(range(0x420, 0x430)))
        self.assertNotEqual(am.codeview_guid_zeroed(pe_image(age=1)), am.codeview_guid_zeroed(pe_image(age=2)))
        self.assertNotEqual(am.codeview_guid_zeroed(pe_image(code=b"aaaa")), am.codeview_guid_zeroed(pe_image(code=b"bbbb")))
        self.assertEqual(am.codeview_guid_zeroed(b"not a pe"), b"not a pe")
        bad = bytearray(a)
        bad[0x41C:0x420] = b"NB10"
        with self.assertRaises(ValueError):
            am.codeview_guid_zeroed(bytes(bad))

    def test_authenticode_rule_gives_back_the_unsigned_file(self):
        for symbols in (False, True):
            u, s = pe_image(symbols=symbols), pe_image(symbols=symbols, signed=True)
            self.assertNotEqual(u, s)
            self.assertEqual(am.authenticode_stripped(s), u)
            self.assertEqual(am.authenticode_stripped(u), u)
        s = pe_image(signed=True)
        t = pe_image(symbols=True, signed=True)  # 7 bytes of padding at 0x619..0x61f
        for bad in (s + b"\0", s[:-1], t[:0x61C] + b"\1" + t[0x61D:]):
            with self.assertRaises(ValueError):
                am.authenticode_stripped(bad)
        start = struct.unpack_from("<I", s, 0x40 + 24 + 112 + 4 * 8)[0]
        rev = bytearray(s)
        struct.pack_into("<H", rev, start + 4, 0x0100)
        with self.assertRaises(ValueError):
            am.authenticode_stripped(bytes(rev))

    def test_compare_official_removes_signatures_and_guids_only(self):
        off = os.path.join(self.d, "official")
        tree(off, {"ucrt64/bin/git.exe": pe_image(guid=b"O" * 16, signed=True)})
        quiet(am.cmd_zip, off, os.path.join(self.d, "official.zip"))
        un = os.path.join(self.d, "un")
        tree(un, {"ucrt64/bin/git.exe": pe_image(guid=b"U" * 16)})
        quiet(am.cmd_strip, un)
        quiet(am.cmd_zip, un, os.path.join(self.d, "un.zip"))
        rc, out = quiet(am.cmd_compare_official, os.path.join(self.d, "un.zip"), os.path.join(self.d, "official.zip"))
        self.assertEqual(rc, 0, out)
        self.assertIn("Authenticode signatures removed: 1\n", out)
        # (rev 1.6) the rule line and R2 on both sides
        self.assertIn("rule: R3 (Authenticode signature removed), then R2 (CodeView RSDS GUID zeroed) and R1 (PE TimeDateStamp "
                      "and CheckSum zeroed), the same on both sides\n", out)
        self.assertIn("CodeView GUIDs zeroed: 2\n", out)
        bad = os.path.join(self.d, "bad")
        tree(bad, {"ucrt64/bin/git.exe": pe_image(guid=b"U" * 16, code=b"evil")})
        quiet(am.cmd_strip, bad)
        quiet(am.cmd_zip, bad, os.path.join(self.d, "bad.zip"))
        rc, out = quiet(am.cmd_compare_official, os.path.join(self.d, "bad.zip"), os.path.join(self.d, "official.zip"))
        self.assertEqual(rc, 1)
        self.assertIn("differs: ucrt64/bin/git.exe", out)

    def test_compare_official_needs_r2_on_both_sides(self):
        # (rev 1.6) Without R2, or with R2 on one side only, the two builds differ; age and path stay compared.
        off, un = am.authenticode_stripped(pe_image(guid=b"O" * 16, signed=True)), pe_image(guid=b"U" * 16)
        n = am.pe_normalized
        self.assertNotEqual(n(off), n(un))
        self.assertNotEqual(n(am.codeview_guid_zeroed(off)), n(un))
        self.assertNotEqual(n(off), n(am.codeview_guid_zeroed(un)))
        self.assertEqual(n(am.codeview_guid_zeroed(off)), n(am.codeview_guid_zeroed(un)))
        for other in (pe_image(guid=b"U" * 16, age=2), pe_image(guid=b"U" * 16, code=b"edit")):
            self.assertNotEqual(n(am.codeview_guid_zeroed(off)), n(am.codeview_guid_zeroed(other)))
        path = bytearray(un)
        path[0x434] = ord("y")
        self.assertNotEqual(n(am.codeview_guid_zeroed(off)), n(am.codeview_guid_zeroed(bytes(path))))
        top = os.path.join(self.d, "o")
        tree(top, {"ucrt64/bin/git.exe": pe_image(guid=b"O" * 16, signed=True)})
        quiet(am.cmd_zip, top, os.path.join(self.d, "o.zip"))
        bad = os.path.join(self.d, "b")
        bad_rsds = bytearray(pe_image(guid=b"U" * 16))
        bad_rsds[0x41C:0x420] = b"NB10"
        tree(bad, {"ucrt64/bin/git.exe": bytes(bad_rsds)})
        quiet(am.cmd_strip, bad)
        quiet(am.cmd_zip, bad, os.path.join(self.d, "b.zip"))
        rc, out = quiet(am.cmd_compare_official, os.path.join(self.d, "b.zip"), os.path.join(self.d, "o.zip"))
        self.assertEqual(rc, 1)
        self.assertIn("cannot apply rule R3 or R2 to ucrt64/bin/git.exe: a CodeView debug entry is not an RSDS record", out)

    def test_compare_rules_are_chosen_by_exact_flags(self):
        a, b = os.path.join(self.d, "a"), os.path.join(self.d, "b")
        tree(a, {"ucrt64/bin/git.exe": pe_image(guid=b"A" * 16)})
        tree(b, {"ucrt64/bin/git.exe": pe_image(guid=b"B" * 16)})
        za, zb = os.path.join(self.d, "a.zip"), os.path.join(self.d, "b.zip")
        quiet(am.cmd_zip, a, za)
        quiet(am.cmd_zip, b, zb)
        self.assertEqual(quiet(am.main, ["compare", za, zb])[0], 1)
        self.assertEqual(quiet(am.main, ["compare", za, zb, "--normalize-pe"])[0], 1)
        self.assertEqual(quiet(am.main, ["compare", za, zb, "--zero-codeview-guid"])[0], 0)
        self.assertEqual(quiet(am.main, ["compare", za, zb, "--zero-codeview-guid", "--normalize-pe"])[0], 0)
        self.assertEqual(quiet(am.main, ["compare", za, zb, "--zero-codeview-guid", "--zero-codeview-guid"])[0], 2)
        self.assertEqual(quiet(am.main, ["compare", za, zb, "--loose"])[0], 2)

    def test_strip_drops_the_dlls_only_git_credential_manager_uses(self):
        top = os.path.join(self.d, "m")
        gcm = ["ucrt64/bin/libSkiaSharp.dll", "ucrt64/bin/libHarfBuzzSharp.dll", "ucrt64/bin/msalruntime.dll", "ucrt64/bin/av_libglesv2.dll"]
        tree(top, dict([(g, b"x") for g in gcm] + [("ucrt64/bin/libcurl-4.dll", b"x"), ("ucrt64/bin/msalruntime.dll.txt", b"x")]))
        quiet(am.cmd_strip, top)
        self.assertEqual(am.list_files(top), ["cmd/git.exe", "etc/fstab", "etc/gitconfig", "ucrt64/bin/git.exe",
                                              "ucrt64/bin/libcurl-4.dll", "ucrt64/bin/msalruntime.dll.txt"])

    def test_zip_names_that_could_escape_are_refused(self):
        z = os.path.join(self.d, "evil.zip")
        with zipfile.ZipFile(z, "w") as f:
            f.writestr("../evil.exe", b"x")
        with self.assertRaises(SystemExit):
            am.zip_files(z)


ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def workflow_permissions(text):
    """Permissions blocks of a workflow as (scope, {name: level}); scope is 'workflow' or the job name."""
    import re
    out = []
    lines = text.split("\n")
    job = None
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            job = m.group(1)
        s0 = line.strip()
        if s0.startswith("permissions:") and "{" in s0:
            body = s0.split("{", 1)[1].rsplit("}", 1)[0]
            perms = dict((kv.split(":")[0].strip(), kv.split(":")[1].strip()) for kv in body.split(",") if kv.strip())
            out.append(("workflow" if not line.startswith(" ") else job, perms))
        elif s0 == "permissions:":
            indent = len(line) - len(line.lstrip())
            perms = {}
            j = i + 1
            while j < len(lines) and (lines[j].strip() == "" or len(lines[j]) - len(lines[j].lstrip()) > indent):
                s = lines[j].strip()
                if s and not s.startswith("#"):
                    k, _, v = s.partition(":")
                    perms[k.strip()] = v.strip()
                j += 1
            out.append(("workflow" if indent == 0 else job, perms))
            i = j
            continue
        i += 1
    return out


class WorkflowTests(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(ROOT, ".github", "workflows", name), encoding="utf-8") as f:
            return f.read()

    def test_watch_opens_an_issue_with_the_minimal_token_permissions(self):
        text = self.read("watch.yml")
        self.assertEqual(workflow_permissions(text), [("workflow", {"contents": "read", "issues": "write"})])
        self.assertIn("gh issue create", text)
        for other in ("contents: write", "pull-requests: write", "actions: write", "packages: write", "id-token: write"):
            self.assertNotIn(other, text)

    def test_build_is_read_only_except_the_release_job(self):
        perms = dict(workflow_permissions(self.read("build.yml")))
        self.assertEqual(perms["workflow"], {"contents": "read"})
        self.assertEqual(perms["release"], {"contents": "write", "id-token": "write", "attestations": "write"})
        self.assertEqual(len(workflow_permissions(self.read("build.yml"))), 2)

    def test_upstream_pins_only_inputs_the_build_uses(self):
        with open(os.path.join(ROOT, "UPSTREAM.json"), encoding="utf-8") as f:
            u = json.load(f)
        for k in ("gfwTag", "gfwTagObject", "gfwCommit", "gitSdk64", "buildExtra", "mingwPackages", "sourceDateEpoch", "athenaBuild"):
            self.assertIn(k, u)
        text = self.read("build.yml")
        self.assertIn('"ATHENA_BUILD=$($u.athenaBuild)"', text)
        self.assertIn('"GIT_SDK_64=$($u.gitSdk64)"', text)
        self.assertIn('run: bash scripts/ci/setup-sdk.sh "$GIT_SDK_64" "$BUILD_EXTRA" D:/git-sdk-64-build-installers\n', text)
        self.assertNotIn("setup-git-for-windows-sdk@", text)

    def test_pins_are_those_of_the_official_build(self):
        # (rev 1.5, owner decision D1) git-sdk-64 main at the official build (Nov 30, 2026, 14:14 UTC; the next commit
        # adds the release's own packages), build-extra main before the build, MINGW-packages with tag=2.56.1.windows.2
        # and pkgrel=1, and the official build's SOURCE_DATE_EPOCH (makepkg's start time, 2026-11-30 16:54:08 UTC: the
        # official exes' TimeDateStamp and the docs' "Last updated" line).
        with open(os.path.join(ROOT, "UPSTREAM.json"), encoding="utf-8") as f:
            u = json.load(f)
        self.assertEqual((u["gitSdk64"], u["buildExtra"], u["mingwPackages"], u["sourceDateEpoch"]),
                         ("f68b4e1609a0e7e6e3d086949870ee931ed53320", "a648f79df5fca59d713df85a89a2620f62ee3ff3",
                          "1263be20973d5739ce5bb8846dc5b0f57a772f85", 1796057648))

    def test_each_lane_uploads_its_sdk_package_list(self):
        text = self.read("build.yml")
        step = text[text.index("name: mingit-${{ matrix.lane }}"):]
        step = step[:step.index("if-no-files-found")]
        self.assertIn("out/sdk-packages.txt", step)
        self.assertLess(text.index("pacman -Q | sort > out/sdk-packages.txt"), text.index("name: mingit-${{ matrix.lane }}"))

    def test_lane_artifact_paths_are_all_under_out(self):
        # (rev 1.4) upload-artifact roots the artifact at the paths' least common ancestor; verify reads
        # lanes/mingit-<lane>/MinGit-*-64-bit.zip and lanes/mingit-patched-a/source.tar.gz, so that root must be out/.
        text = self.read("build.yml")
        step = text[text.index("name: mingit-${{ matrix.lane }}"):]
        block = step[step.index("path: |") + len("path: |"):step.index("if-no-files-found")]
        paths = [line.strip() for line in block.split("\n") if line.strip()]
        self.assertEqual(paths, ["out/MinGit-*-64-bit.zip", "out/source.tar.gz", "out/sdk-packages.txt"])
        self.assertIn("unzip -q lanes/mingit-$lane-unverified/MinGit-*-64-bit.zip", text)
        self.assertIn("cp lanes/mingit-patched-a-unverified/source.tar.gz", text)

    def test_lane_zips_are_named_unverified_and_kept_three_days(self):
        # (rev 1.5, R14-A) only verify's release artifact has been checked
        text = self.read("build.yml")
        step = text[text.index("      - uses: actions/upload-artifact@"):]
        step = step[:step.index("if-no-files-found")]
        self.assertIn("          name: mingit-${{ matrix.lane }}-unverified\n          retention-days: 3\n", step)
        self.assertEqual(text.count("retention-days:"), 2)  # +1: the r1.9b proof report

    def test_release_waits_for_compare_official(self):
        # (rev 1.5, R14-B) no tag or release unless compare-official passes
        text = self.read("build.yml")
        verify = text[text.index("\n  verify:\n"):text.index("\n  release:\n")]
        order = ["name: The two patched lanes agree", "name: The unpatched lane equals the official MinGit",
                 "python3 scripts/athena_mingit.py compare-official unpatched.zip official.zip\n",
                 "name: Name the release zip and write pin.json", "name: release\n"]
        self.assertEqual([verify.index(x) for x in order], sorted(verify.index(x) for x in order))
        for loose in ("continue-on-error", "|| true", "if: always()", "if: failure()"):
            self.assertNotIn(loose, text)
        release = text[text.index("\n  release:\n"):]
        self.assertIn("    if: github.ref_type == 'tag'\n    needs: [verify, proof]\n", release)  # r1.9b: the release waits for the proof

    def test_patched_lanes_rule_chain(self):
        text = self.read("build.yml")
        self.assertIn('''          if python3 scripts/athena_mingit.py compare patched-a.zip patched-b.zip; then
            echo "rule: bit-for-bit"
          elif python3 scripts/athena_mingit.py compare patched-a.zip patched-b.zip --zero-codeview-guid; then
            echo "rule: equal after zeroing the CodeView RSDS GUID only (R2)"
          else
            python3 scripts/athena_mingit.py compare patched-a.zip patched-b.zip --zero-codeview-guid --normalize-pe
            echo "rule: equal after zeroing the CodeView RSDS GUID and PE TimeDateStamp and CheckSum only (R2, R1)"
          fi
''', text)


class CheckoutAndBuildScriptTests(unittest.TestCase):
    """(rev 1.4) Run 49929270920: CRLF patches, no /usr/bin/git for makepkg, a shallow fetch of a tag."""

    def read(self, rel, mode="r"):
        with open(os.path.join(ROOT, rel), mode) as f:
            return f.read()

    def test_checkout_converts_no_line_endings_and_the_patches_are_lf(self):
        lines = [x.strip() for x in self.read(".gitattributes").split("\n") if x.strip() and not x.startswith("#")]
        self.assertEqual(lines, ["* -text"])
        for name in sorted(os.listdir(os.path.join(ROOT, "patches"))):
            self.assertNotIn(b"\r", self.read(os.path.join("patches", name), "rb"), name)

    def run_script(self, repo, lane="patched", drop=None):
        import subprocess
        import shutil
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        with open(os.path.join(tmp, "cygpath"), "w") as f:
            f.write("#!/bin/sh\necho \"$2\"\n")
        os.chmod(os.path.join(tmp, "cygpath"), 0o755)
        with open(os.path.join(tmp, "git"), "w") as f:  # past the guards, the first git call stops the script
            f.write("#!/bin/sh\necho fake git >&2\nexit 99\n")
        os.chmod(os.path.join(tmp, "git"), 0o755)
        env = {"PATH": tmp + os.pathsep + os.environ.get("PATH", ""), "GFW_TAG": "v1", "GFW_TAG_OBJECT": "a",
               "GFW_COMMIT": "b", "GFW_VERSION": "1", "ATHENA_BUILD": "1", "BUILD_EXTRA": "c",
               "MINGW_PACKAGES": "d", "SOURCE_DATE_EPOCH": "1"}
        if drop:
            del env[drop]
        p = subprocess.run(["bash", os.path.join(repo, "scripts", "ci", "build-in-sdk.sh"), lane, os.path.join(tmp, "out")],
                           env=env, capture_output=True, text=True, timeout=60)
        return p.returncode, p.stderr

    def test_build_script_refuses_a_crlf_patch_before_anything_else(self):
        import shutil
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        repo = os.path.join(tmp, "repo")
        for d in ("scripts", "patches"):
            shutil.copytree(os.path.join(ROOT, d), os.path.join(repo, d))
        name = sorted(os.listdir(os.path.join(repo, "patches")))[0]
        path = os.path.join(repo, "patches", name)
        with open(path, "rb") as f:
            data = f.read()
        with open(path, "wb") as f:
            f.write(data.replace(b"\n", b"\r\n"))
        rc, err = self.run_script(repo)
        self.assertEqual(rc, 5, err)
        self.assertIn("a patch has CR bytes", err)
        self.assertIn(name, err)

    def test_build_script_stops_when_grep_fails(self):
        # (rev 1.5, R14-C) grep exit 2 (here: no patch file at all) is not "no CR found"
        import shutil
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        repo = os.path.join(tmp, "repo")
        shutil.copytree(os.path.join(ROOT, "scripts"), os.path.join(repo, "scripts"))
        os.makedirs(os.path.join(repo, "patches"))
        rc, err = self.run_script(repo)
        self.assertEqual(rc, 5, err)
        self.assertTrue(err.rstrip().endswith("a patch has CR bytes (the checkout converted it) or grep failed (2)"), err)
        self.assertNotIn("fake git", err)

    def test_working_clone_converts_to_crlf_with_a_global_autocrlf_false(self):
        # (rev 1.5, R14-C; rev 1.6: autocrlf=true like the official build) the script's own clone line, run with
        # core.autocrlf=false in the global config
        import subprocess
        import shutil
        s = self.read(os.path.join("scripts", "ci", "build-in-sdk.sh"))
        line = 'git clone -q --shared --no-checkout --no-tags -c core.autocrlf=true "$mirror" "$src"\n'
        self.assertEqual(s.count(line), 1)
        self.assertNotIn("autocrlf=false", s)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        cfg = os.path.join(tmp, "gitconfig")
        with open(cfg, "w") as f:
            f.write("[core]\n\tautocrlf = false\n[user]\n\tname = t\n\temail = t@t\n")
        env = dict(os.environ, GIT_CONFIG_GLOBAL=cfg, GIT_CONFIG_NOSYSTEM="1", HOME=tmp)
        run = lambda cmd: subprocess.run(cmd, cwd=tmp, env=env, check=True, capture_output=True, shell=isinstance(cmd, str), executable="/bin/bash" if isinstance(cmd, str) else None)
        run(["git", "init", "-q", "w"])
        with open(os.path.join(tmp, "w", "a.txt"), "wb") as f:
            f.write(b"one\ntwo\n")
        run(["git", "-C", "w", "-c", "core.autocrlf=false", "add", "a.txt"])
        run(["git", "-C", "w", "commit", "-q", "-m", "a"])
        run(["git", "clone", "-q", "--bare", "w", "m.git"])
        for name, cmd in (("src", line), ("ctl", line.replace(" -c core.autocrlf=true", ""))):
            run('mirror=m.git; src=%s; %s git -C "$src" checkout -q --detach HEAD' % (name, cmd))
            with open(os.path.join(tmp, name, "a.txt"), "rb") as f:
                data = f.read()
            self.assertEqual(data, b"one\r\ntwo\r\n" if name == "src" else b"one\ntwo\n", name)
        st = subprocess.run(["git", "-C", "src", "status", "--porcelain"], cwd=tmp, env=env, capture_output=True, text=True)
        self.assertEqual((st.returncode, st.stdout), (0, ""))

    def test_build_uses_the_official_cargo_home(self):
        # (rev 1.6) the Rust panic paths hold CARGO_HOME; the official one, exported before please.sh runs
        s = self.read(os.path.join("scripts", "ci", "build-in-sdk.sh"))
        line = "export CARGO_HOME='D:\\a\\git-for-windows-automation\\git-for-windows-automation\\home\\.cargo'\n"
        self.assertEqual(s.count(line), 1)
        self.assertEqual(s.count("CARGO_HOME"), 4)  # (rev 1.7) and the log line, once in its text and once as its value
        self.assertEqual(s.count('echo "build-in-sdk: CARGO_HOME=$CARGO_HOME"\n'), 1)
        self.assertLess(s.index(line), s.index("please.sh build-mingw-w64-git"))
        self.assertLess(s.index("set -euo pipefail"), s.index(line))

    def test_sdk_script_refuses_anything_but_two_full_commit_ids(self):
        import subprocess
        script = os.path.join(ROOT, "scripts", "ci", "setup-sdk.sh")
        good = "f68b4e1609a0e7e6e3d086949870ee931ed53320"
        for args, msg in (([good, good], "usage: setup-sdk.sh <git-sdk-64 commit> <build-extra commit> <output folder>"),
                          (["main", good, "out"], "not a full commit id: main"),
                          ([good, good[:39], "out"], "not a full commit id: " + good[:39]),
                          ([good.upper(), good, "out"], "not a full commit id: " + good.upper())):
            p = subprocess.run(["bash", script] + args, capture_output=True, text=True, timeout=60, env={"PATH": os.environ.get("PATH", "")})
            self.assertEqual((p.returncode, p.stderr.strip()), (2, msg))

    def test_sdk_script_builds_the_sdk_at_the_pinned_commit(self):
        s = self.read(os.path.join("scripts", "ci", "setup-sdk.sh"))
        for line in ('git -C "$tmp" fetch -q --filter=blob:none --depth=1 origin "$sdk_commit"\n',
                     'test "$(git -C "$tmp" rev-parse HEAD)" = "$sdk_commit" || { echo "git-sdk-64 is not at $sdk_commit" >&2; exit 3; }\n',
                     'test "$(git -C "$be" rev-parse HEAD)" = "$build_extra" || { echo "build-extra is not at $build_extra" >&2; exit 3; }\n',
                     '  --out="$out" --sdk="$tmp" --head="$sdk_commit" build-installers\n',
                     'want="$(git -C "$tmp" ls-tree --name-only "$sdk_commit:var/lib/pacman/local" | sort)"\n',
                     'test -n "$want" && test "$want" = "$have" || { echo "the SDK\'s packages are not those of git-sdk-64 $sdk_commit" >&2; exit 3; }\n',
                     '  printf \'%s\\n\' "$(cygpath -aw "$u/usr/bin/core_perl")" "$(cygpath -aw "$u/usr/bin")" "$(cygpath -aw "$u/ucrt64/bin")" >>"$GITHUB_PATH"\n'):
            self.assertEqual(s.count(line), 1, line)

    def test_build_script_needs_every_pin_and_a_known_lane(self):
        rc, err = self.run_script(ROOT, drop="ATHENA_BUILD")
        self.assertEqual((rc, err.strip()), (2, "missing ATHENA_BUILD"))
        rc, err = self.run_script(ROOT, lane="other")
        self.assertEqual((rc, err.strip()), (2, "lane must be patched or unpatched"))

    def test_build_script_uses_please_sh_layout_and_checks_the_tag_in_a_full_clone(self):
        s = self.read(os.path.join("scripts", "ci", "build-in-sdk.sh"))
        self.assertIn("url=https://github.com/git-for-windows/git.git\n", s)
        self.assertIn('mirror="$pkg/git"\nsrc="$pkg/src/git"\n', s)
        self.assertIn('git clone -q --bare "$url" "$mirror"\n', s)
        self.assertIn('test "$(git -C "$mirror" cat-file -t "$GFW_TAG_OBJECT")" = tag || '
                      '{ echo "$GFW_TAG_OBJECT is not a tag object" >&2; exit 3; }', s)
        self.assertIn('rev-parse --verify -q "refs/tags/$GFW_TAG")" = "$GFW_TAG_OBJECT" || '
                      '{ echo "tag object differs" >&2; exit 3; }', s)
        self.assertEqual(s.count('rev-parse --verify -q "refs/tags/$GFW_TAG^{commit}")" = "$GFW_COMMIT" || '
                                 '{ echo "tag commit differs" >&2; exit 3; }'), 2)
        self.assertEqual(s.count("--depth"), 1)  # only the pinned build-extra and MINGW-packages commits
        self.assertIn("printf '#!/bin/sh\\n\\nexec /ucrt64/bin/git.exe \"$@\"\\n' >/usr/bin/git", s)
        self.assertIn('test -x /usr/bin/git || { echo "/usr/bin/git is not executable" >&2; exit 2; }', s)

    def test_build_script_tags_the_patched_head_deterministically_and_installs_the_split_packages(self):
        s = self.read(os.path.join("scripts", "ci", "build-in-sdk.sh"))
        self.assertIn('want="v$GFW_VERSION.athena.$ATHENA_BUILD"', s)
        self.assertIn('GIT_COMMITTER_DATE="@$SOURCE_DATE_EPOCH +0000" git -C "$src" tag -a -m "Athena MinGit $want" "$want" HEAD', s)
        self.assertIn("for-each-ref --points-at=HEAD --format='%(refname:short)' 'refs/tags/v[0-9]*')\" = \"$want\" ||\n"
                      "  { echo \"the v* tag at HEAD is not exactly $want\" >&2; exit 3; }", s)
        self.assertIn("describe --match='v[0-9]*' HEAD)\" = \"$want\" || { echo \"git describe is not $want\" >&2; exit 3; }", s)
        self.assertIn("*.sig|*-git-archimport-*|*-git-cvs-*|*-git-p4-*|*-gitweb-*) ;;", s)
        self.assertIn('--mingit "${pkgs[@]}"', s)

    # (rev 1.7) run 49958819851: every lane built "<version>.dirty"

    def wait_lines(self):
        # (r1.9b, A5) the lag-robust wait: from its first line to the line before the index rewrite
        s = self.read(os.path.join("scripts", "ci", "build-in-sdk.sh"))
        a = s.index("newest=0\n")
        b = s.index('git -C "$src" reset -q --hard HEAD\n')
        return [s[a:b].rstrip("\n"), 'git -C "$src" reset -q --hard HEAD']

    def script_lines(self, *starts):
        s = self.read(os.path.join("scripts", "ci", "build-in-sdk.sh"))
        out = []
        for st in starts:
            hits = [x for x in s.split("\n") if x.startswith(st)]
            self.assertEqual(len(hits), 1, st)
            out.append(hits[0])
        return out

    def test_index_is_written_again_in_a_later_second_like_the_official_reset(self):
        s = self.read(os.path.join("scripts", "ci", "build-in-sdk.sh"))
        reset = 'git -C "$src" reset -q --hard HEAD\n'
        wait = self.wait_lines()[0] + '\n'
        self.assertEqual(s.count(wait), 1)
        self.assertEqual(s.count(reset), 1)
        self.assertEqual([x for x in s.split("\n") if " reset " in x and not x.startswith("#")], [reset.rstrip("\n")])
        self.assertEqual(s.index(wait) + len(wait), s.index(reset))
        # after everything that writes the working tree (checkout, git am, the tag) and before every check and please.sh
        self.assertLess(s.index('git -C "$src" checkout -q --detach "$GFW_COMMIT"'), s.index(wait))
        self.assertLess(s.index('--committer-date-is-author-date "$repo"/patches/*.patch'), s.index(wait))
        self.assertLess(s.index('tag -a -m "Athena MinGit $want" "$want" HEAD\nfi\n'), s.index(wait))
        self.assertLess(s.index(reset), s.index('describe="$(GIT_CONFIG_PARAMETERS="$gcp" git -C "$src" describe --dirty'))
        self.assertLess(s.index(reset), s.index("for-each-ref --points-at=HEAD"))
        self.assertLess(s.index(reset), s.index("please.sh build-mingw-w64-git"))

    def make_racy_crlf_clone(self, tmp):
        import subprocess
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", HOME=tmp, GIT_CONFIG_GLOBAL=os.path.join(tmp, "gitconfig"))
        with open(env["GIT_CONFIG_GLOBAL"], "w") as f:
            f.write("[user]\n\tname = t\n\temail = t@t\n")
        run = lambda cmd: subprocess.run(cmd, cwd=tmp, env=env, check=True, capture_output=True, text=True,
                                         shell=isinstance(cmd, str), executable="/bin/bash" if isinstance(cmd, str) else None)
        run(["git", "init", "-q", "w"])
        for i in range(20):
            with open(os.path.join(tmp, "w", "f%d.txt" % i), "wb") as f:
                f.write(b"one\ntwo\n")
        run(["git", "-C", "w", "-c", "core.autocrlf=false", "add", "."])
        run(["git", "-C", "w", "commit", "-q", "-m", "a"])
        run(["git", "-C", "w", "tag", "-a", "-m", "v", "v1.0"])
        run(["git", "clone", "-q", "--bare", "w", "m.git"])
        clone, = self.script_lines('git clone -q --shared --no-checkout --no-tags -c core.autocrlf=true "$mirror" "$src"')
        run('mirror=m.git; src=src; %s; git -C src fetch -q origin refs/tags/v1.0:refs/tags/v1.0; git -C src checkout -q --detach v1.0' % clone)
        # as on Windows (whole-second file times): the index's mtime is the newest file's second, so the files are racy
        newest = max(int(os.stat(os.path.join(tmp, "src", "f%d.txt" % i)).st_mtime) for i in range(20))
        os.utime(os.path.join(tmp, "src", ".git", "index"), (newest, newest))
        return run

    def pkgbuild_gcp(self, tmp, lines):
        import subprocess
        os.makedirs(os.path.join(tmp, "pkg"), exist_ok=True)
        with open(os.path.join(tmp, "pkg", "PKGBUILD"), "w") as f:
            f.write("pkgname=x\n" + "".join(x + "\n" for x in lines) + "sha256sums=()\n")
        code = "\n".join(self.script_lines("test \"$(grep -c '^export GIT_CONFIG_PARAMETERS='", 'gcp="$(grep ', 'case "$gcp" in'))
        return subprocess.run(["bash", "-c", "set -euo pipefail; pkg=pkg\n" + code + '\nprintf "%s" "$gcp"'], cwd=tmp,
                              capture_output=True, text=True, timeout=60)

    # the pinned PKGBUILD's line (MINGW-packages 1263be20, mingw-w64-git/PKGBUILD line 62)
    PKGBUILD_GCP = "export GIT_CONFIG_PARAMETERS=\"${GIT_CONFIG_PARAMETERS:+$GIT_CONFIG_PARAMETERS }'core.autocrlf=false' 'core.eol=lf'\""

    def test_git_config_parameters_come_from_the_pinned_pkgbuild_line(self):
        import shutil
        for lines, rc, out, err in (([self.PKGBUILD_GCP], 0, "'core.autocrlf=false' 'core.eol=lf'", ""),
                                    ([self.PKGBUILD_GCP, self.PKGBUILD_GCP], 3, "", "expected one GIT_CONFIG_PARAMETERS line in the PKGBUILD"),
                                    ([], 3, "", "expected one GIT_CONFIG_PARAMETERS line in the PKGBUILD"),
                                    (['export GIT_CONFIG_PARAMETERS="core.autocrlf=false"'], 3, "", "cannot read the PKGBUILD's GIT_CONFIG_PARAMETERS")):
            tmp = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, tmp, True)
            p = self.pkgbuild_gcp(tmp, lines)
            self.assertEqual((p.returncode, p.stdout, p.stderr.strip()), (rc, out, err), lines)

    def test_racy_crlf_clone_is_dirty_under_the_pkgbuild_config_until_the_index_is_rewritten(self):
        import shutil
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        run = self.make_racy_crlf_clone(tmp)
        gcp = self.pkgbuild_gcp(tmp, [self.PKGBUILD_GCP]).stdout
        describe = lambda: run(["env", "GIT_CONFIG_PARAMETERS=" + gcp, "git", "-C", "src", "describe", "--dirty", "--match=v[0-9]*"]).stdout.strip()
        status = lambda: run(["env", "GIT_OPTIONAL_LOCKS=0", "GIT_CONFIG_PARAMETERS=" + gcp, "git", "-C", "src", "status", "--porcelain"]).stdout
        self.assertEqual(len(status().split("\n")) - 1, 20)  # the control: racy CRLF files under the PKGBUILD's config
        wait, reset = self.wait_lines()
        run("src=src; " + wait + "\n" + reset)
        self.assertEqual(status(), "")
        self.assertEqual(describe(), "v1.0")
        for i in range(20):
            with open(os.path.join(tmp, "src", "f%d.txt" % i), "rb") as f:
                self.assertEqual(f.read(), b"one\r\ntwo\r\n")

    def test_racy_crlf_clone_without_the_rewrite_says_dirty(self):
        import shutil
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        run = self.make_racy_crlf_clone(tmp)
        gcp = self.pkgbuild_gcp(tmp, [self.PKGBUILD_GCP]).stdout
        out = run(["env", "GIT_CONFIG_PARAMETERS=" + gcp, "git", "-C", "src", "describe", "--dirty", "--match=v[0-9]*"]).stdout.strip()
        self.assertEqual(out, "v1.0-dirty")

    def test_build_logs_the_version_inputs_before_makepkg(self):
        s = self.read(os.path.join("scripts", "ci", "build-in-sdk.sh"))
        for line in ('manifest="$src/compat/win32/git.manifest"\n',
                     'echo "build-in-sdk: CARGO_HOME=$CARGO_HOME"\n',
                     'echo "build-in-sdk: compat/win32/git.manifest: $(grep -c $\'\\r$\' "$manifest") of $(wc -l <"$manifest") lines end in CRLF"\n',
                     'porcelain="$(GIT_OPTIONAL_LOCKS=0 GIT_CONFIG_PARAMETERS="$gcp" git -C "$src" status --porcelain | wc -l)"\n',
                     'describe="$(GIT_CONFIG_PARAMETERS="$gcp" git -C "$src" describe --dirty --match=\'v[0-9]*\')"\n',
                     'echo "build-in-sdk: before makepkg, with GIT_CONFIG_PARAMETERS=$gcp: git status --porcelain: $porcelain lines; git describe --dirty: $describe"\n'):
            self.assertEqual(s.count(line), 1, line)
        self.assertLess(s.index("porcelain=\"$("), s.index("describe=\"$("))  # status first, and it takes no lock
        # (rev 1.8) logged only: the gate moved to the tree makepkg built
        self.assertNotIn('if test "$describe" != "$want"', s)
        self.assertGreater(s.index("exit 6"), s.index("please.sh build-mingw-w64-git"))

    # (rev 1.8) run 49973122125: the tree was clean before makepkg, and the build was <version>.dirty again

    BUILD_LINE = '(cd "$src" && env -u SOURCE_DATE_EPOCH /usr/src/build-extra/please.sh build-mingw-w64-git --only-x86_64 -o "$out/pkg" HEAD)'
    CONF_LINES = ("grep -qF 'for c in \"$MAKEPKG_CONF.d\"/*.conf; do' /usr/share/makepkg/util/config.sh ||\n"
                  "  { echo \"makepkg does not read /etc/makepkg_mingw.conf.d\" >&2; exit 3; }\n"
                  "mkdir -p /etc/makepkg_mingw.conf.d\n"
                  "printf 'SOURCE_DATE_EPOCH=%s\\n' \"$SOURCE_DATE_EPOCH\" >/etc/makepkg_mingw.conf.d/athena-source-date-epoch.conf\n"
                  "echo \"build-in-sdk: makepkg starts without SOURCE_DATE_EPOCH (REPRODUCIBLE off, as in the official build); its config sets SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH\"\n")

    def test_makepkg_starts_without_source_date_epoch_and_its_config_sets_the_official_one(self):
        # as the official build (git-for-windows-automation run 46466952977, job pkg): no SOURCE_DATE_EPOCH when makepkg
        # starts (makepkg f68b4e16 lines 82-87: REPRODUCIBLE off, so lines 1322-1326 touch nothing); makepkg's config,
        # read at line 1035, sets the official value, which the official exes carry as their TimeDateStamps
        s = self.read(os.path.join("scripts", "ci", "build-in-sdk.sh"))
        self.assertEqual([x for x in s.split("\n") if "please.sh build-mingw-w64-git" in x and not x.startswith("#")],
                         [self.BUILD_LINE])
        self.assertEqual(s.count("env -u "), 1)
        self.assertEqual(s.count(self.CONF_LINES), 1)
        self.assertEqual(s.index(self.CONF_LINES) + len(self.CONF_LINES), s.index(self.BUILD_LINE))
        self.assertEqual(s.count("/etc/makepkg_mingw.conf.d"), 4)  # +1: the r1.9b A3 log line
        self.assertEqual(s.count("export SOURCE_DATE_EPOCH\n"), 1)
        self.assertLess(s.index("export SOURCE_DATE_EPOCH\n"), s.index('GIT_COMMITTER_DATE="@$SOURCE_DATE_EPOCH +0000"'))

    def test_the_config_guard_fails_closed(self):
        import subprocess
        import shutil
        guard = self.CONF_LINES.split("mkdir")[0]
        for text, rc in (('\t\tif [[ -d "$MAKEPKG_CONF.d" ]]; then\n\t\t\tfor c in "$MAKEPKG_CONF.d"/*.conf; do\n', 0), ("source_safe \"$MAKEPKG_CONF\"\n", 3)):
            tmp = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, tmp, True)
            with open(os.path.join(tmp, "config.sh"), "w") as f:
                f.write(text)
            p = subprocess.run(["bash", "-c", "set -euo pipefail\n" + guard.replace("/usr/share/makepkg/util/config.sh", "config.sh") + "echo passed"],
                               cwd=tmp, capture_output=True, text=True, timeout=60)
            self.assertEqual((p.returncode, p.stderr.strip()), (rc, "" if rc == 0 else "makepkg does not read /etc/makepkg_mingw.conf.d"))

    # makepkg f68b4e16: usr/bin/makepkg lines 82-87, the config's .d files (util/config.sh, read at line 1035),
    # extract_git's checkout, lines 1322-1326; then what GIT-VERSION-GEN runs and the SOURCE_DATE_EPOCH build() sees
    FAKE_MAKEPKG = ("#!/bin/bash\n"
                    "set -e\n"
                    "REPRODUCIBLE=0\n"
                    "if [[ -n $SOURCE_DATE_EPOCH ]]; then\n\tREPRODUCIBLE=1\nelse\n\tSOURCE_DATE_EPOCH=$(date +%s)\nfi\n"
                    "export SOURCE_DATE_EPOCH\n"
                    "if [[ -d \"$FAKE_CONF.d\" ]]; then\n\tfor c in \"$FAKE_CONF.d\"/*.conf; do\n\t\tsource $c\n\tdone\nfi\n"
                    "GIT_CONFIG_PARAMETERS=\"$FAKE_GCP\" git checkout -q --force --no-track -B makepkg v1.0 --\n"
                    "if (( REPRODUCIBLE )); then\n\tfind . -exec touch -h -d @$SOURCE_DATE_EPOCH {} +\nfi\n"
                    "GIT_CONFIG_PARAMETERS=\"$FAKE_GCP\" git describe --dirty --match='v[0-9]*' >../describe.txt\n"
                    "bash -c 'echo \"$SOURCE_DATE_EPOCH\"' >../sde.txt\n")

    def makepkg_on_a_clean_crlf_clone(self, cmd, sde):
        import shutil
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        run = self.make_racy_crlf_clone(tmp)
        wait, reset = self.wait_lines()
        run("src=src; " + wait + "\n" + reset)
        with open(os.path.join(tmp, "please.sh"), "w") as f:
            f.write(self.FAKE_MAKEPKG)
        gcp = self.pkgbuild_gcp(tmp, [self.PKGBUILD_GCP]).stdout
        conf = os.path.join(tmp, "etc", "makepkg_mingw.conf")
        env = ["env"] + (["SOURCE_DATE_EPOCH=" + sde] if sde else ["-u", "SOURCE_DATE_EPOCH"]) + ["FAKE_GCP=" + gcp, "FAKE_CONF=" + conf]
        code = cmd.replace("/usr/src/build-extra/please.sh", "bash " + os.path.join(tmp, "please.sh")).replace("/etc/makepkg_mingw.conf.d", conf + ".d")
        run(env + ["bash", "-c", "set -euo pipefail; src=src; out=out\n" + code])
        res = []
        for name in ("describe.txt", "sde.txt"):
            with open(os.path.join(tmp, name)) as f:
                res.append(f.read().strip())
        with open(os.path.join(tmp, "src", "f0.txt"), "rb") as f:
            return res[0], f.read(), res[1]

    def test_source_date_epoch_at_makepkg_start_makes_the_crlf_tree_dirty(self):
        # the control: makepkg started with the job's SOURCE_DATE_EPOCH (rev 1.7's line) touches every file and the
        # index to one second, and the clean CRLF clone reads as modified under the PKGBUILD's config
        old = self.BUILD_LINE.replace("env -u SOURCE_DATE_EPOCH ", "")
        self.assertEqual(self.makepkg_on_a_clean_crlf_clone(old, "1796057648"), ("v1.0-dirty", b"one\r\ntwo\r\n", "1796057648"))
        describe, data, sde = self.makepkg_on_a_clean_crlf_clone(old, None)
        self.assertEqual((describe, data), ("v1.0", b"one\r\ntwo\r\n"))
        self.assertNotEqual(sde, "1796057648")  # without the config file, makepkg's own clock

    def test_the_script_lines_give_a_clean_tree_and_the_official_source_date_epoch(self):
        lines = self.CONF_LINES.split("mkdir", 1)[1]
        self.assertEqual(self.makepkg_on_a_clean_crlf_clone("mkdir" + lines + self.BUILD_LINE, "1796057648"),
                         ("v1.0", b"one\r\ntwo\r\n", "1796057648"))

    def built_gate(self):
        s = self.read(os.path.join("scripts", "ci", "build-in-sdk.sh"))
        a = s.index("for f in GIT-VERSION-FILE git-gui/GIT-VERSION-FILE; do\n")
        b = s.index("esac\n", s.index('case "$built_version $built_gitgui" in\n')) + 5
        return s, a, b, s[a:b]

    def run_built_gate(self, lane, describe, version, gitgui):
        import subprocess
        import shutil
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        os.makedirs(os.path.join(tmp, "src", "git-gui"))
        os.makedirs(os.path.join(tmp, "src", "compat", "win32"))
        with open(os.path.join(tmp, "src", "compat", "win32", "git.manifest"), "wb") as f:
            f.write(b"<a>\r\n</a>\r\n" + b"<b/>\r\n" * 23)  # 25 lines, all end in CRLF
        for rel, text in (("GIT-VERSION-FILE", version), (os.path.join("git-gui", "GIT-VERSION-FILE"), gitgui)):
            if text is not None:
                with open(os.path.join(tmp, "src", rel), "w") as f:
                    f.write(text + "\n")
        want = "v1.athena.1" if lane == "patched" else "v1"
        git = ("git() { test \"$GIT_CONFIG_PARAMETERS\" = \"'core.autocrlf=false' 'core.eol=lf'\" || return 7; "
               + ("echo %s; }\n" % describe if describe else "return 128; }\n"))
        code = ("set -euo pipefail\nlane=%s; want=%s; src=src; gcp=\"'core.autocrlf=false' 'core.eol=lf'\"; "
                "manifest=\"$src/compat/win32/git.manifest\"\n%s%secho passed\n") % (lane, want, git, self.built_gate()[3])
        p = subprocess.run(["bash", "-c", code], cwd=tmp, capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout, p.stderr

    def test_the_built_tree_gate_stops_every_lane(self):
        # (rev 1.8; Architect ruling Dec 16 2026: every lane) the describe of makepkg's working copy under the
        # PKGBUILD's config, GIT-VERSION-FILE and git-gui/GIT-VERSION-FILE; exit 6 on any dirty or wrong version
        self.assertNotIn("lane", self.built_gate()[3])
        gg = "GITGUI_VERSION=0.21.GITGUI"
        for lane, describe, version, gitgui, rc in (
                ("unpatched", "v1", "GIT_VERSION=1", gg, 0),
                ("unpatched", "v1", "GIT_VERSION=1\r", gg, 0),  # GIT-VERSION-FILE.in is CRLF in the CRLF tree
                ("unpatched", "v1", "GIT_VERSION=1.dirty\r", gg, 6),
                ("unpatched", "v1-dirty", "GIT_VERSION=1", gg, 6),
                ("unpatched", "v1", "GIT_VERSION=1.dirty", gg, 6),
                ("unpatched", "v1", "GIT_VERSION=1", "GITGUI_VERSION=0.21.GITGUI-dirty", 6),
                ("unpatched", "v1", "GIT_VERSION=2", gg, 6),
                ("unpatched", "v1", None, gg, 6),
                ("unpatched", "v1", "GIT_VERSION=1", None, 6),
                ("unpatched", None, "GIT_VERSION=1", gg, 6),
                ("patched", "v1.athena.1", "GIT_VERSION=1.athena.1", gg, 0),
                ("patched", "v1.athena.1-dirty", "GIT_VERSION=1.athena.1.dirty", gg, 6),
                ("patched", "v1.athena.1", "GIT_VERSION=1.athena.1.dirty", gg, 6),
                ("patched", "v1.athena.1", "GIT_VERSION=1.athena.1", "GITGUI_VERSION=0.21.GITGUI-dirty", 6),
                ("patched", "v1", "GIT_VERSION=1", gg, 6)):
            got, out, err = self.run_built_gate(lane, describe, version, gitgui)
            self.assertEqual(got, rc, (lane, describe, version, gitgui, err))
            self.assertEqual(out.endswith("passed\n"), rc == 0)
            if version is not None and gitgui is not None:
                self.assertIn("build-in-sdk: built tree: git describe --dirty: %s; %s; %s; compat/win32/git.manifest: 25 CRLF lines\n"
                              % (describe or "(git describe failed)", version.rstrip("\r"), gitgui), out)
        self.assertIn("the built tree is v1-dirty (GIT_VERSION=1), not v1 (GIT_VERSION=1): the build does not carry the expected version",
                      self.run_built_gate("unpatched", "v1-dirty", "GIT_VERSION=1", gg)[2])
        self.assertIn("the build is dirty: GIT_VERSION=1, GITGUI_VERSION=0.21.GITGUI-dirty",
                      self.run_built_gate("unpatched", "v1", "GIT_VERSION=1", "GITGUI_VERSION=0.21.GITGUI-dirty")[2])
        self.assertIn("src/git-gui/GIT-VERSION-FILE is missing: cannot tell which version was built",
                      self.run_built_gate("patched", "v1.athena.1", "GIT_VERSION=1.athena.1", None)[2])

    def test_the_gate_runs_on_the_tree_makepkg_built_before_any_mingit(self):
        s, a, b, gate = self.built_gate()
        self.assertEqual(s.count("exit 6"), 4)  # +1: the r1.9b A4 manifest gate
        self.assertTrue(all(a < m.start() < b for m in __import__("re").finditer("exit 6", s)))
        self.assertLess(s.index(self.BUILD_LINE), a)  # after makepkg's checkout, prepare() and build()
        self.assertLess(b, s.index("pkgs=()\n"))
        self.assertLess(b, s.index("please.sh make_installers_from_mingw_w64_git"))
        self.assertLess(s.index('want="v$GFW_VERSION.athena.$ATHENA_BUILD"\n'), a)
        for line in ('built_describe="$(GIT_CONFIG_PARAMETERS="$gcp" git -C "$src" describe --dirty --match=\'v[0-9]*\')" || built_describe="(git describe failed)"\n',
                     'built_version="$(cat "$src/GIT-VERSION-FILE")"; built_version="${built_version%$\'\\r\'}"\n',
                     'built_gitgui="$(cat "$src/git-gui/GIT-VERSION-FILE")"\n',
                     'want_version="GIT_VERSION=$(printf \'%s\' "${want#v}" | sed \'s/-/./g\')"\n'):
            self.assertEqual(gate.count(line), 1, line)
        self.assertIn('src="$pkg/src/git"\n', s)  # makepkg's own working copy (srcdir/git), which it checks out again


class R19bTests(unittest.TestCase):
    """r1.9b: patch 0003, A1, A2, A7, A9, A11, A16 and the proof job."""
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

    def read(self, rel):
        with open(os.path.join(self.root, rel), encoding="utf-8") as f:
            return f.read()

    def test_patch_0003_is_present_lf_and_within_its_cap(self):
        names = sorted(os.listdir(os.path.join(self.root, "patches")))
        self.assertEqual(len(names), 3)
        self.assertEqual(names[2], "0003-mingw-final-path-from-the-NT-name-inside-an-AppContainer.patch")
        p3 = self.read(os.path.join("patches", names[2]))
        self.assertNotIn("\r", p3)
        changed = lambda t: len([x for x in t.split("\n") if x[:1] in "+-" and not x.startswith(("+++", "---"))])
        self.assertLessEqual(changed(p3), 150)
        self.assertLessEqual(sum(changed(self.read(os.path.join("patches", n))) for n in names[:2]), 300)
        for needle in ("athena_final_path", "ATHENA_VOLUME_NAME_NT", "ERROR_ACCESS_DENIED", "is_in_app_container()",
                       "mingw_chdir", "mingw_getcwd", "mingw_strbuf_realpath"):
            self.assertIn(needle, p3)
        self.assertNotIn("QueryDosDeviceW", "".join(x for x in p3.split("\n") if x.startswith("+")))

    def test_a1_rsds_pointer_must_match_the_mapped_address(self):
        a = pe_image()
        self.assertEqual(am.codeview_guid_zeroed(a).count(b"\0"), a.count(b"\0") + 16)
        bad = bytearray(a)
        struct.pack_into("<I", bad, 0x400 + 24, 0x420)  # PointerToRawData moved, AddressOfRawData unchanged
        with self.assertRaises(ValueError):
            am.codeview_guid_zeroed(bytes(bad))
        outside = bytearray(a)
        struct.pack_into("<II", outside, 0x40 + 24 + 112 + 48, 0x9000, 28)  # debug directory outside every section
        with self.assertRaises(ValueError):
            am.codeview_guid_zeroed(bytes(outside))
        mixed = bytearray(a)  # a POGO entry (type 13) before the CodeView entry, record moved after both entries
        entry = bytes(mixed[0x400:0x41C])
        record = bytes(mixed[0x41C:0x49C])
        mixed[0x400:0x41C] = entry[:12] + struct.pack("<I", 13) + entry[16:]
        mixed[0x41C:0x438] = entry[:20] + struct.pack("<II", 0x2038, 0x438)
        mixed[0x438:0x438 + len(record)] = record
        struct.pack_into("<I", mixed, 0x40 + 24 + 112 + 6 * 8 + 4, 56)
        z = am.codeview_guid_zeroed(bytes(mixed))
        self.assertEqual([i for i in range(len(mixed)) if z[i] != mixed[i]], list(range(0x438 + 4, 0x438 + 20)))

    def test_caps_gates_and_source_tarball_are_pinned(self):
        w = self.read(os.path.join(".github", "workflows", "build.yml"))
        self.assertIn('echo "patch lines changed (0003): $n"\n          test "$n" -le 150\n', w)
        s = self.read(os.path.join("scripts", "ci", "build-in-sdk.sh"))
        self.assertIn('if test "$mcrlf" != 25 || test "$mlines" != 25; then\n', s)
        self.assertIn('cp "$repo"/patches/*.patch "$stage/$top/patches/"\n', s)
        self.assertIn('mingw-w64-git) | tar -x -C "$stage/$top"', s)
        c = self.read(os.path.join("scripts", "athena_mingit.py"))
        self.assertIn("if draw != hraw + (rawva - hva):\n", c)
        a = self.read(os.path.join("tools", "acprobe", "acprobe.c"))
        self.assertIn('proof_result(L"cleanup", ok,', a)

    def test_a2_signatures_on_both_sides(self):
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        off, un = os.path.join(d, "off"), os.path.join(d, "un")
        tree(off, {"ucrt64/bin/git.exe": pe_image(guid=b"O" * 16, signed=True)})
        tree(un, {"ucrt64/bin/git.exe": pe_image(guid=b"U" * 16, signed=True)})
        quiet(am.cmd_zip, off, os.path.join(d, "off.zip"))
        quiet(am.cmd_strip, un)
        quiet(am.cmd_zip, un, os.path.join(d, "un.zip"))
        rc, out = quiet(am.cmd_compare_official, os.path.join(d, "un.zip"), os.path.join(d, "off.zip"))
        self.assertEqual(rc, 0, out)
        self.assertIn("Authenticode signatures removed: 2\n", out)
        a, b = pe_image(signed=True, guid=b"O" * 16), pe_image(signed=True, guid=b"U" * 16)
        self.assertEqual(am.authenticode_stripped(a), pe_image(guid=b"O" * 16))
        self.assertEqual(am.authenticode_stripped(b), pe_image(guid=b"U" * 16))

    def test_a7_conf_lines_are_anchored_at_a_line_start(self):
        s = self.read(os.path.join("scripts", "ci", "build-in-sdk.sh"))
        anchor = "\ngrep -qF 'for c in \"$MAKEPKG_CONF.d\"/*.conf; do' /usr/share/makepkg/util/config.sh ||\n"
        self.assertEqual(s.count(anchor), 1)
        prefixed = s.replace(anchor, anchor.replace("\ngrep", "\n! grep", 1), 1)
        self.assertEqual(prefixed.count(anchor), 0)  # mutation N80: a prefix on the line no longer matches

    def test_a11_pin_has_the_four_new_fields(self):
        import hashlib
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        top = os.path.join(d, "m")
        tree(top)
        quiet(am.cmd_strip, top)
        z = os.path.join(d, "m.zip")
        quiet(am.cmd_zip, top, z)
        args = {"--version": "2.56.1.windows.2", "--build": "2", "--release-date": "2026-11-30", "--floor": "2.56.1.windows.2",
                "--url": "https://x/m.zip", "--source-url": "https://x"}
        pin = json.loads(quiet(am.cmd_pin, z, args)[1])
        names = sorted(n for n in os.listdir(os.path.join(self.root, "patches")) if n.endswith(".patch"))
        series = b"".join(open(os.path.join(self.root, "patches", n), "rb").read() for n in names)
        up = json.loads(self.read("UPSTREAM.json"))
        self.assertEqual(pin["patchSeriesSha256"], hashlib.sha256(series).hexdigest())
        self.assertEqual((pin["upstreamTag"], pin["upstreamCommit"]), (up["gfwTag"], up["gfwCommit"]))
        self.assertEqual(pin["licenses"], ["GPL-2.0-only"])
        self.assertEqual(up["athenaBuild"], 2)

    def test_workflow_caps_proof_and_draft_first_release(self):
        w = self.read(os.path.join(".github", "workflows", "build.yml"))
        self.assertIn("Patch size cap (0003 at most 150 changed lines)", w)
        self.assertIn("patches/0001-*.patch patches/0002-*.patch", w)
        proof = w[w.index("\n  proof:\n"):w.index("\n  release:\n")]
        self.assertIn("needs: verify\n", proof)
        self.assertIn("runs-on: windows-2025", proof)
        self.assertIn("run-proof-as-std.ps1", proof)
        self.assertIn("9f058f66dead5fb24f69fd068a691cdfa170efc5dd902cf57c62c9e6c79b0198", proof)
        self.assertIn("needs: [verify, proof]", w)
        self.assertIn("./t0060-path-utils.sh && ./t1504-ceiling-dirs.sh", w)
        rel = w[w.index("\n  release:\n"):]
        self.assertLess(rel.index("--draft"), rel.index("gh release upload"))
        self.assertLess(rel.index("gh release upload"), rel.index("--draft=false"))
        self.assertIn("Source offer:", rel)
        self.assertNotIn('gh release create "$REF_NAME" dist-release/*', w)

    def test_proof_launcher_grants_only_its_own_folders_and_fails_closed(self):
        c = self.read(os.path.join("tools", "acprobe", "acprobe.c"))
        p = c[c.index("r1.9b proof mode"):c.index("int wmain(")]
        self.assertIn("CreateAppContainerProfile", p)
        self.assertIn("DeleteAppContainerProfile", p)
        self.assertEqual(p.count("GRANT_ACCESS"), 5)
        self.assertNotIn("MountPointManager", p)
        for i in ("1", "2", "3", "4", "5", "6", "7", "8", "9", "10a", "cleanup"):
            self.assertIn('proof_result(L"%s"' % i, p)
        ps = self.read(os.path.join("tools", "acprobe", "run-proof-as-std.ps1"))
        self.assertIn("Remove-LocalUser", ps)
        self.assertNotIn("C:\\Users /grant", ps)


if __name__ == "__main__":
    unittest.main()
