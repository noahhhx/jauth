#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:?Usage: ./release.sh <version> (e.g. ./release.sh 0.1.0)}"

if ! echo "$VERSION" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "ERROR: version must be semver (e.g. 1.0.0)" >&2
  exit 1
fi

if [[ -n $(git status --porcelain) ]]; then
  echo "ERROR: working tree is dirty. Commit or stash changes first." >&2
  exit 1
fi

# The tree is clean (checked above), so any failure from here on can restore the version bump.
trap 'git checkout -- Cargo.toml Cargo.lock' ERR

# The [package] version is the first `version = ` line in Cargo.toml; in Cargo.lock it
# is the line right after `name = "jauth"`.
sed -i "0,/^version = \".*\"/s//version = \"$VERSION\"/" Cargo.toml
sed -i "/^name = \"jauth\"$/{n;s/^version = \".*\"/version = \"$VERSION\"/}" Cargo.lock

# Fail before committing anything if the two files disagree.
cargo update --workspace --locked

git add Cargo.toml Cargo.lock
git commit -m "release $VERSION"
git tag "v$VERSION"

git push origin main "v$VERSION"

gh release create "v$VERSION" --title "v$VERSION" --generate-notes

echo "Release v$VERSION pushed. Watch the build at:"
echo "  gh run list --workflow release.yml"
