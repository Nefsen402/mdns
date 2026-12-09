#!/bin/bash
# Makes a release: puts a new version in everything that has one, names the
# Unreleased section of CHANGELOG.md for it and starts a new one, and commits
# that as "v<version>" with a tag of the same name. Nothing is pushed.
#
#     ./release.sh VERSION        such as 1.2.0 (a leading v is allowed)
#
# What has the version: Cargo.toml, the mdnsd entry of Cargo.lock, the .TH line
# of each man page, pkgver of packaging/arch/PKGBUILD, and a new entry on top
# of packaging/debian/changelog, whose lines are the first sentence of each
# item under Unreleased (read them, and `git commit --amend` if they should say
# more). The packages built by packaging/release.sh, and `mdnsd -V`, take
# theirs from Cargo.toml.
#
# It needs a clean working tree, a version newer than the last, and something
# under Unreleased. If anything fails, the files it changed are put back.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
cd "$root"

die() { echo "release.sh: $*" >&2; exit 1; }

[ $# -eq 1 ] || { echo "usage: ./release.sh VERSION   (such as 1.2.0)" >&2; exit 2; }
new=${1#v}
[[ $new =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "not a version such as 1.2.0 or 1.2.0-rc1: $1"

old=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
[ -n "$old" ] || die "no version in Cargo.toml"
[ "$new" != "$old" ] && [ "$(printf '%s\n%s\n' "$old" "$new" | sort -V | tail -n 1)" = "$new" ] ||
    die "$new is not newer than $old"

git rev-parse --git-dir >/dev/null 2>&1 || die "not a git repository"
[ -z "$(git status --porcelain --untracked-files=no)" ] || die "the working tree has changes that are not committed"
! git rev-parse -q --verify "refs/tags/v$new" >/dev/null || die "the tag v$new exists"

# What is under Unreleased: the lines up to the next version's.
unreleased() { awk '/^## /{ on = ($0 == "## Unreleased"); next } on' CHANGELOG.md; }
grep -q '^## Unreleased$' CHANGELOG.md || die "CHANGELOG.md has no Unreleased section"
unreleased | grep -q '^- ' || die "nothing is listed under Unreleased in CHANGELOG.md"

files=(Cargo.toml Cargo.lock CHANGELOG.md man/*.? packaging/arch/PKGBUILD packaging/debian/changelog)
finished=0
cleanup() { [ "$finished" = 1 ] || { echo "release.sh: failed; putting the files back" >&2; git checkout -q -- "${files[@]}"; }; }
trap cleanup EXIT

# Apply a sed script to a file, and fail if that changed nothing.
edit() {
    local file=$1 script=$2 before
    before=$(md5sum < "$file")
    sed -i "$script" "$file"
    [ "$before" != "$(md5sum < "$file")" ] || die "$file has nothing to change to $new"
}

dots=${old//./\\.}
edit Cargo.toml "0,/^version = \"$dots\"\$/s//version = \"$new\"/"
edit Cargo.lock "/^name = \"mdnsd\"\$/{n;s/^version = .*/version = \"$new\"/}"
for page in man/*.?; do
    edit "$page" "/^\\.TH /s/\"mdnsd $dots\"/\"mdnsd $new\"/"
done

# Arch has no hyphen in a version, and Debian sorts a pre-release before the release with a tilde.
edit packaging/arch/PKGBUILD "s/^pkgver=.*/pkgver=${new//-/_}/"
sed -i 's/^pkgrel=.*/pkgrel=1/' packaging/arch/PKGBUILD

# The Debian entry: the first sentence of each item, as the lines of it, by the maintainer of the last.
maintainer=$(sed -n 's/^ -- \(.*>\)  .*/\1/p' packaging/debian/changelog | head -n 1)
[ -n "$maintainer" ] || die "no maintainer in packaging/debian/changelog"
bullets=$(unreleased | awk '
    function flush() { if (item != "") { sub(/\. .*/, ".", item); gsub(/`/, "", item); print item } item = "" }
    /^- /  { flush(); item = substr($0, 3); next }
    /^  /  { if (item != "") { sub(/^ +/, ""); item = item " " $0 } next }
    END    { flush() }
' | while IFS= read -r line; do
    printf '%s\n' "$line" | fold -s -w 70 | sed -e 's/ *$//' -e '1s/^/  * /' -e '2,$s/^/    /'
done)
entry=$(mktemp)
trap 'rm -f "$entry"; cleanup' EXIT
printf 'mdnsd (%s-1) unstable; urgency=medium\n\n%s\n\n -- %s  %s\n\n' "${new//-/\~}" "$bullets" "$maintainer" "$(date -R)" > "$entry"
cat "$entry" packaging/debian/changelog > "$entry.new" && cat "$entry.new" > packaging/debian/changelog && rm -f "$entry.new"

# Name what was Unreleased for the version, and start a new section above it.
edit CHANGELOG.md "s/^## Unreleased\$/## Unreleased\n\n## $new/"

# Cargo.lock must still go with Cargo.toml.
cargo metadata --locked --offline --format-version 1 >/dev/null || die "Cargo.lock does not go with Cargo.toml"

git add -- "${files[@]}"
git commit -q -m "v$new"
git tag "v$new"
finished=1

echo "Released v$new (was $old): committed and tagged, nothing pushed."
echo "Look at it with: git show --stat v$new"
echo "Push it with:    git push && git push origin v$new"
