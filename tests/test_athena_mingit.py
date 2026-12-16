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
        for k in ("gfwTag", "gfwTagObject", "gfwCommit", "buildExtra", "mingwPackages", "sourceDateEpoch", "athenaBuild"):
            self.assertIn(k, u)
        self.assertIn('"ATHENA_BUILD=$($u.athenaBuild)"', self.read("build.yml"))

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
        self.assertIn("unzip -q lanes/mingit-$lane/MinGit-*-64-bit.zip", text)
        self.assertIn("cp lanes/mingit-patched-a/source.tar.gz", text)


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


if __name__ == "__main__":
    unittest.main()
