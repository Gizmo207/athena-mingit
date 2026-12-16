#!/bin/bash
# Runs inside the Git for Windows SDK (build-installers flavor) on a windows-2025 runner. Builds MinGit from the
# pinned inputs. Usage: build-in-sdk.sh <patched|unpatched> <output folder>
# The pins come from the workflow's env (read from UPSTREAM.json): GFW_TAG, GFW_TAG_OBJECT, GFW_COMMIT, GFW_VERSION,
# BUILD_EXTRA, MINGW_PACKAGES, SOURCE_DATE_EPOCH.
set -euo pipefail
lane="$1"
out="$(cygpath -au "$2")"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
for v in GFW_TAG GFW_TAG_OBJECT GFW_COMMIT GFW_VERSION BUILD_EXTRA MINGW_PACKAGES SOURCE_DATE_EPOCH; do
  test -n "${!v:-}" || { echo "missing $v" >&2; exit 2; }
done
export SOURCE_DATE_EPOCH
pinned_checkout() { # <url> <folder> <commit>
  if test ! -d "$2/.git"; then git init -q "$2"; fi
  git -C "$2" fetch -q --depth 1 "$1" "$3"
  git -C "$2" checkout -q --detach FETCH_HEAD
  test "$(git -C "$2" rev-parse HEAD)" = "$3" || { echo "$2 is not at $3" >&2; exit 3; }
}
pinned_checkout https://github.com/git-for-windows/build-extra /usr/src/build-extra "$BUILD_EXTRA"
pinned_checkout https://github.com/git-for-windows/MINGW-packages /usr/src/MINGW-packages "$MINGW_PACKAGES"
src=/usr/src/MINGW-packages/mingw-w64-git/src/git
rm -rf "$src"
git init -q "$src"
git -C "$src" fetch -q --depth 50 https://github.com/git-for-windows/git "refs/tags/$GFW_TAG:refs/tags/$GFW_TAG"
test "$(git -C "$src" rev-parse "refs/tags/$GFW_TAG")" = "$GFW_TAG_OBJECT" || { echo "tag object differs" >&2; exit 3; }
test "$(git -C "$src" rev-parse "refs/tags/$GFW_TAG^{commit}")" = "$GFW_COMMIT" || { echo "tag commit differs" >&2; exit 3; }
git -C "$src" checkout -q --detach "$GFW_COMMIT"
if test "$lane" = patched; then
  # Fixed identity and dates, so both patched lanes make the same commits.
  GIT_COMMITTER_NAME="athena-mingit" GIT_COMMITTER_EMAIL="athena-mingit@athena.local" \
    git -C "$src" am -q --keep-cr --committer-date-is-author-date "$repo"/patches/*.patch
elif test "$lane" != unpatched; then
  echo "lane must be patched or unpatched" >&2; exit 2
fi
mkdir -p "$out/pkg"
(cd "$src" && /usr/src/build-extra/please.sh build-mingw-w64-git --only-x86_64 -o "$out/pkg" HEAD)
pkgs=()
for p in "$out"/pkg/mingw-w64-*-git-[0-9]*.pkg.tar.*; do
  case "$p" in *.sig) ;; *) pkgs+=("--pkg=$p") ;; esac
done
test ${#pkgs[@]} -gt 0 || { echo "no git package was built" >&2; exit 4; }
/usr/src/build-extra/please.sh make_installers_from_mingw_w64_git --version="$GFW_VERSION" -o "$out" --mingit "${pkgs[@]}"
ls "$out"/MinGit-*-64-bit.zip
if test "$lane" = patched; then git -C "$src" archive --format=tar.gz --prefix="git-$GFW_VERSION-athena/" -o "$out/source.tar.gz" HEAD; fi
