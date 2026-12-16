# athena-mingit

Athena's build of [MinGit](https://github.com/git-for-windows/git/releases) for the Windows command sandbox
(Athena story US-22.P9). It is the official Git for Windows MinGit, built from the pinned upstream tag with two small
patches, with the parts Athena's sandbox does not use taken out. Athena downloads exactly one release zip, whose size
and SHA-256 are compiled into Athena (`athena sandbox setup-git`), and checks every file of it on every run.

## What is pinned

`UPSTREAM.json` holds every input: the Git for Windows tag (object and commit), the official MinGit zip (URL, size,
SHA-256) used for the comparison lane, the build-extra and MINGW-packages commits, and SOURCE_DATE_EPOCH. The Git for Windows SDK itself is not pinned: `setup-git-for-windows-sdk` (pinned by commit) has no revision input and installs the SDK that Git for Windows publishes for the current git-sdk-64, so each lane records the SDK it got (package list) in its log and uploads `sdk-packages.txt` with its artifact `mingit-<lane>` (review R11-9). A changed SDK fails closed: the unpatched lane stops matching the official MinGit.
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
3. `patched-a` and `patched-b` must be identical zips; if they are not, they must be equal after zeroing only the PE
   TimeDateStamp and CheckSum fields, and the job says which rule passed.
4. `unpatched` must equal the official MinGit zip after the same strip (PE rule as above).
5. The release (tags `v<version>-athena.<n>` only) carries the zip, `pin.json` (the GitPin Athena compiles in),
   `SHA256SUMS`, the patched source (`git archive`, for the GPL) and a build provenance attestation.

`.github/workflows/watch.yml` checks every day for a newer Git for Windows release and opens an issue.

## Verify a release yourself

```bash
gh release download v2.56.1.windows.2-athena.1 -R Gizmo207/athena-mingit
sha256sum -c SHA256SUMS
gh attestation verify MinGit-2.56.1.2-athena.1-64-bit.zip -R Gizmo207/athena-mingit
```

## License

Git is GPL-2.0-only; the zip keeps Git for Windows' `LICENSE.txt`, and every release attaches the exact patched source.
The scripts and workflows in this repository are under the same license.
