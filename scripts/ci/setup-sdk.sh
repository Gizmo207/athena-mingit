#!/bin/bash
# Makes the Git for Windows SDK (build-installers flavor) at the git-sdk-64 commit pinned in UPSTREAM.json (rev 1.5,
# owner decision D1: the SDK snapshot Git for Windows built v2.56.1.windows.2 with). It does what
# setup-git-for-windows-sdk aed153d1 does (src/git.ts getViaGit, main.ts), which has no revision input: a partial
# (blob:none) clone of git-sdk-64 at the commit, build-extra's please.sh create-sdk-artifact, then PATH, MSYSTEM,
# LC_CTYPE and /dev for the later steps. Runs in the runner's own Git for Windows bash.
# Usage: setup-sdk.sh <git-sdk-64 commit> <build-extra commit> <output folder>
set -euo pipefail
test $# = 3 || { echo "usage: setup-sdk.sh <git-sdk-64 commit> <build-extra commit> <output folder>" >&2; exit 2; }
sdk_commit="$1"
build_extra="$2"
out="$3"
for c in "$sdk_commit" "$build_extra"; do
  [[ "$c" =~ ^[0-9a-f]{40}$ ]] || { echo "not a full commit id: $c" >&2; exit 2; }
done
tmp="${RUNNER_TEMP:-/tmp}/git-sdk-64.git"
rm -rf "$tmp"
git init -q --bare "$tmp"
git -C "$tmp" remote add origin https://github.com/git-for-windows/git-sdk-64
git -C "$tmp" fetch -q --filter=blob:none --depth=1 origin "$sdk_commit"
git -C "$tmp" update-ref HEAD FETCH_HEAD
test "$(git -C "$tmp" rev-parse HEAD)" = "$sdk_commit" || { echo "git-sdk-64 is not at $sdk_commit" >&2; exit 3; }
test "$(git -C "$tmp" config remote.origin.promisor)" = true || { echo "git-sdk-64 is not a partial clone" >&2; exit 3; }
be="$tmp/build-extra"
git init -q "$be"
git -C "$be" fetch -q --depth 1 https://github.com/git-for-windows/build-extra "$build_extra"
git -C "$be" checkout -q --detach FETCH_HEAD
test "$(git -C "$be" rev-parse HEAD)" = "$build_extra" || { echo "build-extra is not at $build_extra" >&2; exit 3; }
MSYSTEM=UCRT64 LC_CTYPE=C.UTF-8 CHERE_INVOKING=1 bash "$be/please.sh" create-sdk-artifact --architecture=x86_64 \
  --out="$out" --sdk="$tmp" --head="$sdk_commit" build-installers
u="$(cygpath -au "$out")"
# The SDK's package database must be the pinned commit's, entry for entry (pacman's local/<name>-<version> folders).
want="$(git -C "$tmp" ls-tree --name-only "$sdk_commit:var/lib/pacman/local" | sort)"
have="$(ls "$u/var/lib/pacman/local" | sort)"
test -n "$want" && test "$want" = "$have" || { echo "the SDK's packages are not those of git-sdk-64 $sdk_commit" >&2; exit 3; }
echo "git-sdk-64 $sdk_commit: $(echo "$have" | wc -l) packages"
mkdir -p "$u/dev/mqueue" "$u/dev/shm"
for l in fd:fd stdin:fd/0 stdout:fd/1 stderr:fd/2; do
  (cd "$u" && MSYS=winsymlinks:sys usr/bin/ln.exe -s "/proc/self/${l#*:}" "/dev/${l%%:*}") || echo "warning: no /dev/${l%%:*}" >&2
done
if test -n "${GITHUB_PATH:-}"; then
  # The action's order: core_perl, usr/bin, ucrt64/bin (each line is put in front of PATH).
  printf '%s\n' "$(cygpath -aw "$u/usr/bin/core_perl")" "$(cygpath -aw "$u/usr/bin")" "$(cygpath -aw "$u/ucrt64/bin")" >>"$GITHUB_PATH"
  printf '%s\n' MSYSTEM=UCRT64 LC_CTYPE=C.UTF-8 >>"$GITHUB_ENV"
fi
