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
        self.assertNotIn("gitSdk64", u)
        for k in ("gfwTag", "gfwTagObject", "gfwCommit", "buildExtra", "mingwPackages", "sourceDateEpoch"):
            self.assertIn(k, u)

    def test_each_lane_uploads_its_sdk_package_list(self):
        text = self.read("build.yml")
        step = text[text.index("name: mingit-${{ matrix.lane }}"):]
        step = step[:step.index("if-no-files-found")]
        self.assertIn("sdk-packages.txt", step)
        self.assertLess(text.index("pacman -Q | sort > sdk-packages.txt"), text.index("name: mingit-${{ matrix.lane }}"))


if __name__ == "__main__":
    unittest.main()
