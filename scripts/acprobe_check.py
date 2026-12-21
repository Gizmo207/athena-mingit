"""Checks the r1.9a acprobe reports (US-22.P9, packet 155 rev 1.9a) and prints one summary line per image and user.

Fails closed (exit 1) when a report is missing or incomplete: no host line, a setup or cleanup step that did not succeed,
a child that did not start, a child that was not in an AppContainer, a GetFinalPathNameByHandleW combination that was not
printed, or a missing ancestor, NUL or mount-manager line. It does not judge the measured values (whether the DOS name
is denied is what the probe measures); it prints them. Standard library only.

    python3 scripts/acprobe_check.py <reports folder> <image> [<image> ...]

Each image's reports are <reports folder>/acprobe-<image>/runner.txt and std.txt (actions/download-artifact layout).
"""
import os
import re
import sys

VOLS = ("DOS", "GUID", "NT", "NONE")
NAMES = ("NORMALIZED", "OPENED")
TARGETS = ("cwd", "sysdir")
USERS = ("runner", "std")
NUL_LINES = ("nul device r", "nul device rw", "nul bare r", "nul bare rw")
CHILD = "ACPROBE [probe] ACPROBE "


def read_report(path):
    with open(path, "rb") as f:
        data = f.read()
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        text = data.decode("utf-16", errors="replace")
    else:
        text = data.decode("utf-8-sig", errors="replace")
    return [line.rstrip("\r") for line in text.split("\n")]


def check_report(lines):
    """Returns (problems, summary) for one report's lines."""
    problems = []
    probe = [line[len(CHILD):] for line in lines if line.startswith(CHILD)]
    host = [line[len("ACPROBE "):] for line in lines if line.startswith("ACPROBE ") and not line.startswith("ACPROBE [")]

    def need(cond, what):
        if not cond:
            problems.append(what)

    hostline = next((h for h in host if h.startswith("host build=")), None)
    need(hostline is not None, "no host line")
    need(any(h.startswith("setup run-folder ok=1 ") for h in host), "the run folder was not made")
    need(any(h.startswith("setup profile ok=1 ") for h in host), "the AppContainer profile was not made")
    need(any(h.startswith("host-final ws=") and len(h) > len("host-final ws=") for h in host), "no host-side final path")
    need(any(h.startswith("host-dacl path=") and " sddl=" in h for h in host), "no ancestor DACL")
    for verb in ("grant", "revoke"):
        n = sum(1 for h in host if h.startswith(verb + " err=0 "))
        need(n == 3, "%s: %d of 3 folders" % (verb, n))
    runs = {}
    for h in host:
        m = re.match(r"^run label=(\S+) started=(\d)(?: exit=(\d+))?", h)
        if m:
            runs[m.group(1)] = (m.group(2), m.group(3))
    for label in ("probe", "git-version", "git-toplevel"):
        need(runs.get(label, ("0", None))[0] == "1" and runs[label][1] is not None, "child %s did not run" % label)
    need(not any(h.startswith("run label=") and "timeout=1" in h for h in host), "a child timed out")
    need(runs.get("probe", (None, None))[1] == "0", "the probe child did not exit 0")
    need("child-token appcontainer=1" in probe, "the probe child was not in an AppContainer")
    need("probe-end" in probe, "the probe's output is truncated")
    gfp = {}
    for p in probe:
        m = re.match(r"^gfp target=(\S+) vol=(\S+) name=(\S+) ret=(\d+) err=(\d+) path=(.*)$", p)
        if m:
            gfp[(m.group(1), m.group(2), m.group(3))] = (int(m.group(4)), int(m.group(5)), m.group(6))
    for t in TARGETS:
        need(any(p.startswith("open target=%s ok=1 " % t) for p in probe), "the %s handle did not open" % t)
        for v in VOLS:
            for n in NAMES:
                need((t, v, n) in gfp, "no line for %s %s %s" % (t, v, n))
    for key in ("longpath ret=", "querydosdevice drive=", "volumename root=", "mountmgr ok="):
        need(any(p.startswith(key) for p in probe), "no %s line" % key.split(" ")[0])
    need(any(p.startswith("ancestor attrs ") for p in probe), "no ancestor attributes line")
    need(any(p.startswith("ancestor list ") for p in probe), "no ancestor list line")
    for key in NUL_LINES:
        need(any(p.startswith(key + " ok=") for p in probe), "no '%s' line" % key)
    need(any(h.startswith("cleanup ok=1 ") for h in host), "cleanup did not finish")
    need("launch-end ok=1" in host, "the launcher did not end cleanly")

    def res(t, v, n):
        if (t, v, n) not in gfp:
            return "missing"
        ret, err, _ = gfp[(t, v, n)]
        return "ok" if ret else "err%d" % err

    def prefix(t):
        path = gfp.get((t, "NT", "NORMALIZED"), (0, 0, ""))[2]
        parts = path.split("\\")
        return "\\".join(parts[:3]) if path.startswith("\\Device\\") and len(parts) > 3 else ""

    def err_of(key):
        p = next((p for p in probe if p.startswith(key)), "")
        m = re.search(r" err=(\d+)", p)
        return ("ok" if m.group(1) == "0" else "err" + m.group(1)) if m else "missing"

    top = [line[len("ACPROBE [git-toplevel] "):] for line in lines if line.startswith("ACPROBE [git-toplevel] ")]
    denied = [p for p in probe if p.startswith("ancestor attrs ok=0 err=5 ")]
    m = re.match(r"^host build=(\S+) edition=(\S+) type=(.+?) elevated=(\d+) user=", hostline or "")
    summary = {
        "build": m.group(1) if m else "?",
        "edition": m.group(2) if m else "?",
        "elevated": m.group(4) if m else "?",
        "dosCwd": res("cwd", "DOS", "NORMALIZED"),
        "dosOpenedCwd": res("cwd", "DOS", "OPENED"),
        "guidCwd": res("cwd", "GUID", "NORMALIZED"),
        "ntCwd": res("cwd", "NT", "NORMALIZED"),
        "ntOpenedCwd": res("cwd", "NT", "OPENED"),
        "dosSysdir": res("sysdir", "DOS", "NORMALIZED"),
        "ntSysdir": res("sysdir", "NT", "NORMALIZED"),
        "sameVolume": "yes" if prefix("cwd") and prefix("cwd") == prefix("sysdir") else "no",
        "queryDosDevice": err_of("querydosdevice "),
        "mountmgr": err_of("mountmgr "),
        "longpath": err_of("longpath "),
        "ancestorsDenied": str(len(denied)),
        "nulDeviceRW": err_of("nul device rw "),
        "nulBareRW": err_of("nul bare rw "),
        "gitToplevel": "exit%s" % (runs.get("git-toplevel", (None, "?"))[1]),
        "gitToplevelOut": top[0] if top else "",
    }
    return problems, summary


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    folder, images = argv[1], argv[2:]
    failed = False
    for image in images:
        for user in USERS:
            path = os.path.join(folder, "acprobe-" + image, user + ".txt")
            if not os.path.isfile(path):
                print("FAIL %s %s: no report (%s)" % (image, user, path))
                failed = True
                continue
            problems, s = check_report(read_report(path))
            for p in problems:
                print("FAIL %s %s: %s" % (image, user, p))
            failed = failed or bool(problems)
            print("SUMMARY %s %s " % (image, user) + " ".join("%s=%s" % (k, v) for k, v in s.items() if k != "gitToplevelOut")
                  + ' gitToplevelOut="%s"' % s["gitToplevelOut"])
            premise = s["dosCwd"] == "err5" and s["ntCwd"] == "ok" and s["sameVolume"] == "yes"
            print("PREMISE %s %s: %s" % (image, user, "holds (DOS denied, NT works, same volume as the system directory)"
                                          if premise else "does not hold"))
    print("acprobe reports: " + ("INCOMPLETE" if failed else "complete"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
