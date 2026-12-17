#!/bin/bash
# Runs inside the Git for Windows SDK (build-installers flavor) on a windows-2025 runner. Builds MinGit from the
# pinned inputs. Usage: build-in-sdk.sh <patched|unpatched> <output folder>
# The pins come from the workflow's env (read from UPSTREAM.json): GFW_TAG, GFW_TAG_OBJECT, GFW_COMMIT, GFW_VERSION,
# ATHENA_BUILD, BUILD_EXTRA, MINGW_PACKAGES, SOURCE_DATE_EPOCH.
# Layout (rev 1.4), as build-extra's please.sh build_mingw_w64_git (pinned commit) and Git for Windows' own
# git-artifacts workflow use it: /usr/src/MINGW-packages/mingw-w64-git/git is a bare clone of
# https://github.com/git-for-windows/git.git (makepkg's source mirror; makepkg refuses a mirror whose origin URL is
# anything else) and mingw-w64-git/src/git is the working clone that please.sh runs in and makepkg checks out.
set -euo pipefail
lane="$1"
out="$(cygpath -au "$2")"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
for v in GFW_TAG GFW_TAG_OBJECT GFW_COMMIT GFW_VERSION ATHENA_BUILD BUILD_EXTRA MINGW_PACKAGES SOURCE_DATE_EPOCH; do
  test -n "${!v:-}" || { echo "missing $v" >&2; exit 2; }
done
case "$lane" in
  patched|unpatched) ;;
  *) echo "lane must be patched or unpatched" >&2; exit 2 ;;
esac
export SOURCE_DATE_EPOCH
# (rev 1.6) Cargo's registry path is compiled into the Rust code's panic messages (sha1dc crate): the official build's
# CARGO_HOME is its HOME (git-for-windows-automation: HOME=<workspace>\home), so the same path, backslashes included.
export CARGO_HOME='D:\a\git-for-windows-automation\git-for-windows-automation\home\.cargo'
# The patches must reach git am as committed, LF only (.gitattributes turns off checkout conversion; run 49929270920
# got them as CRLF and git am --keep-cr failed on setup.c).
rc=0; grep -l $'\r' "$repo"/patches/*.patch >&2 || rc=$?
test "$rc" = 1 || { echo "a patch has CR bytes (the checkout converted it) or grep failed ($rc)" >&2; exit 5; }
# makepkg-mingw needs /usr/bin/git, which the build-installers SDK leaves out (run 49929270920). The same stand-in as
# please.sh create-sdk-artifact makepkg-git and Git for Windows' git-artifacts workflow write.
if test ! -x /usr/bin/git; then
  test -x /ucrt64/bin/git.exe || { echo "no /ucrt64/bin/git.exe in the SDK" >&2; exit 2; }
  printf '#!/bin/sh\n\nexec /ucrt64/bin/git.exe "$@"\n' >/usr/bin/git
fi
test -x /usr/bin/git || { echo "/usr/bin/git is not executable" >&2; exit 2; }
/usr/bin/git --version
pinned_checkout() { # <url> <folder> <commit>
  if test ! -d "$2/.git"; then git init -q "$2"; fi
  git -C "$2" fetch -q --depth 1 "$1" "$3"
  git -C "$2" checkout -q --detach FETCH_HEAD
  test "$(git -C "$2" rev-parse HEAD)" = "$3" || { echo "$2 is not at $3" >&2; exit 3; }
}
pinned_checkout https://github.com/git-for-windows/build-extra /usr/src/build-extra "$BUILD_EXTRA"
pinned_checkout https://github.com/git-for-windows/MINGW-packages /usr/src/MINGW-packages "$MINGW_PACKAGES"
url=https://github.com/git-for-windows/git.git
pkg=/usr/src/MINGW-packages/mingw-w64-git
grep -qF "git+$url#tag=" "$pkg/PKGBUILD" || { echo "the PKGBUILD's git source is not $url" >&2; exit 3; }
mirror="$pkg/git"
src="$pkg/src/git"
rm -rf "$mirror" "$src"
git clone -q --bare "$url" "$mirror"
# The tag, checked in a full clone (no shallow fetch of a tag): its object, the object's type and the commit it peels to.
test "$(git -C "$mirror" cat-file -t "$GFW_TAG_OBJECT")" = tag || { echo "$GFW_TAG_OBJECT is not a tag object" >&2; exit 3; }
test "$(git -C "$mirror" rev-parse --verify -q "refs/tags/$GFW_TAG")" = "$GFW_TAG_OBJECT" || { echo "tag object differs" >&2; exit 3; }
test "$(git -C "$mirror" rev-parse --verify -q "refs/tags/$GFW_TAG^{commit}")" = "$GFW_COMMIT" || { echo "tag commit differs" >&2; exit 3; }
# The working clone borrows the mirror's objects and gets only the pinned tag (please.sh takes the newest v* tag at HEAD).
# (rev 1.6) core.autocrlf=true, as the SDK's /etc/gitconfig gives the official build: windres embeds
# compat/win32/git.manifest byte for byte, and the official exes carry it with CRLF.
git clone -q --shared --no-checkout --no-tags -c core.autocrlf=true "$mirror" "$src"
git -C "$src" fetch -q --no-tags "$mirror" "refs/tags/$GFW_TAG:refs/tags/$GFW_TAG"
test "$(git -C "$src" rev-parse --verify -q "refs/tags/$GFW_TAG^{commit}")" = "$GFW_COMMIT" || { echo "tag commit differs" >&2; exit 3; }
git -C "$src" checkout -q --detach "$GFW_COMMIT"
want="$GFW_TAG"
if test "$lane" = patched; then
  # Fixed identity and dates, so both patched lanes make the same commits and the same tag.
  GIT_COMMITTER_NAME="athena-mingit" GIT_COMMITTER_EMAIL="athena-mingit@athena.local" \
    git -C "$src" am -q --keep-cr --committer-date-is-author-date "$repo"/patches/*.patch
  # please.sh names the package after the v* tag at HEAD and would make one from the clock otherwise; GIT-VERSION-GEN
  # reads annotated tags only. So: one annotated tag with a fixed tagger and date.
  want="v$GFW_VERSION.athena.$ATHENA_BUILD"
  GIT_COMMITTER_NAME="athena-mingit" GIT_COMMITTER_EMAIL="athena-mingit@athena.local" \
    GIT_COMMITTER_DATE="@$SOURCE_DATE_EPOCH +0000" git -C "$src" tag -a -m "Athena MinGit $want" "$want" HEAD
fi
# (rev 1.7) Run 49958819851 built 2.56.1.windows.2.dirty (and 0.21.GITGUI-dirty): makepkg runs git under the PKGBUILD's
# GIT_CONFIG_PARAMETERS (core.autocrlf off, core.eol lf), and Git for Windows compares whole seconds (no USE_NSEC), so
# a file written in the same second as the index is "racy" and git compares its content: a CRLF file against its LF
# blob, with no conversion, is "modified". The official build's index is written again by a later command (git reset
# --hard, in its own workflow step after the clone and a fetch). The same here: wait for the next second, then
# git reset --hard HEAD under the clone's own core.autocrlf=true; the content is clean, so it rewrites only the index.
t0="$(date +%s)"; while test "$(date +%s)" -le "$t0"; do sleep 0.2; done
git -C "$src" reset -q --hard HEAD
# What GIT-VERSION-GEN will see: the PKGBUILD's own GIT_CONFIG_PARAMETERS value, read from the pinned PKGBUILD.
test "$(grep -c '^export GIT_CONFIG_PARAMETERS=' "$pkg/PKGBUILD")" = 1 || { echo "expected one GIT_CONFIG_PARAMETERS line in the PKGBUILD" >&2; exit 3; }
gcp="$(grep '^export GIT_CONFIG_PARAMETERS=' "$pkg/PKGBUILD")"; gcp="${gcp#*\}}"; gcp="${gcp%\"}"
case "$gcp" in "'"*"'") ;; *) echo "cannot read the PKGBUILD's GIT_CONFIG_PARAMETERS" >&2; exit 3 ;; esac
manifest="$src/compat/win32/git.manifest"
echo "build-in-sdk: CARGO_HOME=$CARGO_HOME"
echo "build-in-sdk: compat/win32/git.manifest: $(grep -c $'\r$' "$manifest") of $(wc -l <"$manifest") lines end in CRLF"
porcelain="$(GIT_OPTIONAL_LOCKS=0 GIT_CONFIG_PARAMETERS="$gcp" git -C "$src" status --porcelain | wc -l)"
describe="$(GIT_CONFIG_PARAMETERS="$gcp" git -C "$src" describe --dirty --match='v[0-9]*')"
echo "build-in-sdk: with GIT_CONFIG_PARAMETERS=$gcp: git status --porcelain: $porcelain lines; git describe --dirty: $describe"
# Every lane (Architect ruling, Dec 16 2026): the patched build ships, and it must not carry a -dirty version either.
if test "$describe" != "$want"; then
  echo "git describe --dirty is $describe, not $want: the build would not carry the expected version" >&2; exit 6
fi
test "$(git -C "$src" for-each-ref --points-at=HEAD --format='%(refname:short)' 'refs/tags/v[0-9]*')" = "$want" ||
  { echo "the v* tag at HEAD is not exactly $want" >&2; exit 3; }
test "$(git -C "$src" describe --match='v[0-9]*' HEAD)" = "$want" || { echo "git describe is not $want" >&2; exit 3; }
mkdir -p "$out/pkg"
(cd "$src" && /usr/src/build-extra/please.sh build-mingw-w64-git --only-x86_64 -o "$out/pkg" HEAD)
# Install every package please.sh built, except the .sig files and the ones Git for Windows' git-artifacts workflow
# also leaves out (archimport, cvs, p4, gitweb): the SDK's own split packages (credential-wincred,
# for-windows-addons, ...) require git=<their version>, so git alone would not install.
pkgs=()
for p in "$out"/pkg/mingw-w64-ucrt-x86_64-*.pkg.tar.*; do
  case "${p##*/}" in
    *.sig|*-git-archimport-*|*-git-cvs-*|*-git-p4-*|*-gitweb-*) ;;
    *) pkgs+=("--pkg=$p") ;;
  esac
done
ls "$out"/pkg/mingw-w64-ucrt-x86_64-git-[0-9]*.pkg.tar.* >/dev/null || { echo "no git package was built" >&2; exit 4; }
/usr/src/build-extra/please.sh make_installers_from_mingw_w64_git --version="$GFW_VERSION" -o "$out" --mingit "${pkgs[@]}"
zips=("$out"/MinGit-*-64-bit.zip)
test "${#zips[@]}" = 1 && test -f "${zips[0]}" || { echo "expected exactly one MinGit zip in $out" >&2; exit 4; }
ls -l "${zips[0]}"
if test "$lane" = patched; then git -C "$src" archive --format=tar.gz --prefix="git-$GFW_VERSION-athena/" -o "$out/source.tar.gz" HEAD; fi
