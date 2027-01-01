#!/usr/bin/env bash
# Is a release what checklist row 6.15 asks for? usage: check_release.sh vX.Y.Z   (in a clone with the tags and main, with PYTHON one that has pytest; gh reads the Release)
# The tag is annotated and on main; CITATION.cff, CHANGELOG.md and the frontend's package.json name its version and its day; and neither the tag, the tagger
# nor the Release says anything that scripts/scan_published_text.py keeps out of what is published.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
tag=${1:?vX.Y.Z} version=${1#v} bad=0
say() { echo "  $1: $2"; [ "$2" = ok ] || bad=1; }
is() { if [ "$2" = "$3" ]; then say "$1" ok; else say "$1" "'$2', not '$3'"; fi; }
at() { git show "$tag:$1"; }
scan() { if out=$("${PYTHON:-python3}" scripts/scan_published_text.py --label "$1" 2>&1); then say "$1, scanned" ok; else say "$1, scanned" "$out"; fi; }

is "the tag is annotated" "$(git cat-file -t "$tag" 2>/dev/null)" tag
[ $bad = 0 ] || exit 1
day=$(git for-each-ref "refs/tags/$tag" --format='%(taggerdate:short)')
if git merge-base --is-ancestor "$tag" origin/main; then say "it is on main" ok; else say "it is on main" no; fi
is "CITATION.cff, version" "$(at CITATION.cff | sed -n 's/^version: *//p')" "$version"
is "CITATION.cff, date-released" "$(at CITATION.cff | sed -n "s/^date-released: *//p" | tr -d "\"'")" "$day"
is "CHANGELOG.md, newest version" "$(at CHANGELOG.md | sed -n 's/^## \[\{0,1\}\([0-9][0-9.]*\)\]\{0,1\}.*\(20[0-9-]\{8\}\).*/\1 \2/p' | head -n 1)" "$version $day"
is "package.json" "$(at services/webui-frontend/package.json | python3 -c 'import json, sys; print(json.load(sys.stdin)["version"])')" "$version"
git for-each-ref "refs/tags/$tag" --format='%(contents)' | scan "the tag's message"
git for-each-ref "refs/tags/$tag" --format='%(taggername) %(taggeremail)' | scan "the tagger"
if text=$(gh release view "$tag" --json name,body --jq '.name, .body' 2>/dev/null); then
  scan "the Release" <<<"$text"
  is "files attached to the Release" "$(gh release view "$tag" --json assets --jq '.assets | length')" 0
else
  echo "  the Release: none yet"
fi
exit $bad
