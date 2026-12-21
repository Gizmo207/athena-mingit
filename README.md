# athena-mingit

Athena's build of [MinGit](https://github.com/git-for-windows/git/releases) for the Windows command sandbox
(Athena story US-22.P9). It is the official Git for Windows MinGit, built from the pinned upstream tag with two small
patches, with the parts Athena's sandbox does not use taken out. Athena downloads exactly one release zip, whose size
and SHA-256 are compiled into Athena (`athena sandbox setup-git`), and checks every file of it on every run.

## What is pinned

`UPSTREAM.json` holds every input: the Git for Windows tag (object and commit), the official MinGit zip (URL, size,
SHA-256) used for the comparison lane, the git-sdk-64, build-extra and MINGW-packages commits, and SOURCE_DATE_EPOCH.
Since rev 1.5 (owner decision D1) these are the inputs of the official v2.56.1.windows.2 build:
- `gitSdk64` f68b4e16: git-sdk-64 `main` when Git for Windows built the release (Nov 30, 2026, 16:54 UTC). Every one of
  the 61 packages in the official `etc/package-versions.txt` has that version there, except the git packages the build
  makes itself. `scripts/ci/setup-sdk.sh` makes the build-installers SDK from it the way `setup-git-for-windows-sdk`
  does (that action has no revision input) and checks the SDK's package database against the commit.
- `buildExtra` a648f79d and `mingwPackages` 1263be20: build-extra `main` before the build, and the MINGW-packages commit
  with `tag=2.56.1.windows.2` and `pkgrel=1` (the later git-wrapper changes are not in the release).
- `sourceDateEpoch` 1796057648 (2026-11-30 16:54:08 UTC): makepkg's start time in the official build, which makepkg
  exports as SOURCE_DATE_EPOCH when none is set; the official exes carry it as their PE TimeDateStamp and the HTML
  docs as "Last updated".
  Since rev 1.8 makepkg starts without it, as in the official build (with it set, makepkg touches every source file to
  that time and git then reads the CRLF working tree as modified, so the build says `<version>.dirty`);
  `build-in-sdk.sh` hands it to makepkg through `/etc/makepkg_mingw.conf.d/`, which makepkg reads after that check.
Each lane still records its SDK (package list) in its log and uploads `sdk-packages.txt` (review R11-9).
Workflow actions are pinned by commit SHA.

## The patches (`patches/`)

- `0001`: `sanitize_stdfds()` opens the null device only when one of fds 0 to 2 is really closed. A process whose
  standard handles are all open (every command Athena's launcher starts) never opens it.
- `0002`: inside an AppContainer whose token can't open `\\.\NUL`, git's `/dev/null` opens (`mingw_open`,
  `mingw_fopen`, `mingw_freopen`) get a stand-in: for reading, a pipe whose write end is closed (immediate end of
  file); for writing, a new delete-on-close file in the temp folder. A large discarded output then fills that temp folder's disk until the handle closes (review F9); this only happens on CI and older Windows, where the null device refuses the AppContainer. Outside an AppContainer, or where the open
  works, nothing changes. `run-command.c` reports a failed stand-in as an error instead of using a bad handle.

Why: the default Windows null device DACL has no AppContainer entry (Windows Server, the CI runners); on some Windows
builds it has one (Jarvis, 10.0.26300). The patches make git independent of that. Total patch size stays under 300
lines (design rule).

## What is taken out (`athena/strip.txt`)

`usr/` (the MSYS runtime and sh.exe), the credential managers and helpers, scalar, docx2txt, brotli, the shell
profiles and ssh config, `etc/gitattributes` and the post-install scripts. Hooks, sh.exe/MSYS and git-lfs are left for
Athena story US-22.P10. `etc/gitconfig` is replaced, byte for byte, by `athena/etc-gitconfig`:

```
[core]
	autocrlf = true
	symlinks = false
```

(no includes, no drivers, no credential helper; the same two core defaults as Git for Windows).

## How a release is built (`.github/workflows/build.yml`)

1. Three Windows lanes in the Git for Windows SDK (build-installers flavor), each from a clean checkout of the pinned
   source inputs: `patched-a`, `patched-b` (same inputs, separate runners) and `unpatched`.
   `scripts/ci/build-in-sdk.sh` uses the layout of build-extra's `please.sh build-mingw-w64-git` and of Git for Windows'
   own git-artifacts workflow: `/usr/src/MINGW-packages/mingw-w64-git/git` is a bare clone of
   `https://github.com/git-for-windows/git.git` (makepkg's source mirror) and `mingw-w64-git/src/git` the working clone;
   the tag's object and commit are checked in that full clone; a `/usr/bin/git` stand-in runs the SDK's
   `/ucrt64/bin/git.exe` for makepkg; the patched lanes tag their HEAD `v<version>.athena.<n>` (annotated, fixed tagger and
   date), so both make the same package and `git version` prints `2.56.1.windows.2.athena.1`; every package built is
   installed except archimport, cvs, p4 and gitweb, as Git for Windows does. `.gitattributes` (`* -text`) keeps every file
   byte for byte on the Windows runners (the patches must stay LF).
2. On Linux, each lane's MinGit zip is stripped and re-zipped deterministically (`scripts/athena_mingit.py`).
3. `patched-a` and `patched-b` must be identical zips; if they are not, they must be equal under rule R2, or R2 and
   R1, and the job says which rule passed.
4. `unpatched` must equal the official MinGit zip after the same strip, under rules R3, R2 and R1 only. This is the
   release gate (R14-B): no release zip is named or uploaded unless it passes.
5. The lane artifacts are named `mingit-<lane>-unverified` and kept 3 days (R14-A); only verify's `release` artifact
   has been checked.
6. The release (tags `v<version>-athena.<n>` only) carries the zip, `pin.json` (the GitPin Athena compiles in),
   `SHA256SUMS`, the patched source (`git archive`, for the GPL) and a build provenance attestation.

The comparison rules (`scripts/athena_mingit.py`), the complete list:
- R1 (design rule): PE files may differ in the COFF TimeDateStamp and the optional header CheckSum.
- R2 (rev 1.5, Reviewer-gated): PE files may differ in the 16 GUID bytes of their CodeView RSDS records, found through
  the debug directory. Git for Windows builds with cv2pdb (WITH_PDBS=1), which takes this GUID from the new PDB that
  mspdb140.dll writes: a new random GUID in every build, the official one included. 'RSDS', the age and the PDB path
  are still compared.
- R3 (owner decision D1): an Authenticode signature (the certificate table at the end of the file, at most 7 bytes of
  zero padding before it, and its data directory entry) is removed before comparing.

`.github/workflows/watch.yml` checks every day for a newer Git for Windows release and opens an issue.

## Verify a release yourself

```bash
gh release download v2.56.1.windows.2-athena.1 -R Gizmo207/athena-mingit
sha256sum -c SHA256SUMS
gh attestation verify MinGit-2.56.1.2-athena.1-64-bit.zip -R Gizmo207/athena-mingit
```

## Rev 1.9b: patch 0003 and the AppContainer proof

- `patches/0003-mingw-final-path-from-the-NT-name-inside-an-AppContainer.patch`: on Windows Server 2025 and 2022 the DOS
  form of `GetFinalPathNameByHandleW` is denied inside a classic AppContainer (probe run 50918292585). Only then, and only
  inside an AppContainer, `mingw_getcwd`, `mingw_strbuf_realpath` and `mingw_chdir` map the NT name of the same handle to
  the system drive. Any other volume or failure fails closed (`EACCES`, or `ENAMETOOLONG` when the result does not fit).
- Patch caps: 0001 + 0002 at most 300 changed lines; 0003 at most 150.
- The `patched-a` lane runs Git for Windows' `t0060-path-utils.sh` and `t1504-ceiling-dirs.sh` right after the build.
- The `proof` job (windows-2025, standard user, after `verify`) runs `acprobe proof`: assertions 1-9 and 10a inside a
  self-contained AppContainer, with the published athena.1 zip (sha256 `9f058f66...0198`) as the control. Grants go only
  to the run's own folders. The release job needs `verify` and `proof`.
- The source tarball holds `upstream/`, `patched/`, `patches/`, the build inputs and `MODIFIED.txt`. `pin.json` adds
  `patchSeriesSha256`, `upstreamTag`, `upstreamCommit` and `licenses` (packet 160 teaches the harness these keys).
- A release is created as a draft, gets its assets, and is then published (immutable releases).

## License

Git is GPL-2.0-only; the zip keeps Git for Windows' `LICENSE.txt`, and every release attaches the exact patched source.
The scripts and workflows in this repository are under the same license.
