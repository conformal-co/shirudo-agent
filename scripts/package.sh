#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# The shirudo-agent deb and rpm (packaging/nfpm.yaml), from the static
# binary scripts/build.sh makes.
#
#   scripts/package.sh [outdir]   (default: dist/)
#
# GOARCH=amd64|arm64 (default amd64). The package's version is the
# agent's (main.Version, what `shirudo-agent version` prints): a release
# is a commit tagged v<Version>, packaged as <Version>; any other commit
# is <Version>~dev.<commit date>.<commit>, which sorts before the release
# in dpkg and rpm alike and by date among dev builds. VERSION overrides.
# nFPM: $NFPM, or nfpm on PATH (v2.45 or newer).
set -eu
cd "$(dirname "$0")/.."
out=${1:-dist}
GOARCH=${GOARCH:-amd64}
NFPM=${NFPM:-nfpm}
command -v "$NFPM" >/dev/null 2>&1 || { echo "package.sh: nfpm not found (set NFPM)" >&2; exit 1; }
if [ -z "${VERSION:-}" ]; then
	VERSION=$(sed -n 's/^var Version = "\([0-9][0-9.]*\)"$/\1/p' cmd/shirudo-agent/main.go)
	[ -n "$VERSION" ] || { echo "package.sh: no Version in cmd/shirudo-agent/main.go" >&2; exit 1; }
	if [ "$(git tag --points-at HEAD --list "v$VERSION")" != "v$VERSION" ] || [ -n "$(git status --porcelain)" ]; then
		VERSION="$VERSION~dev.$(git log -1 --format=%cd --date=format:%Y%m%d%H%M%S).$(git rev-parse --short=8 HEAD)"
	fi
fi
case "$VERSION" in *[!A-Za-z0-9.+~]*|"") echo "package.sh: bad VERSION '$VERSION'" >&2; exit 1 ;; esac
GOARCH=$GOARCH scripts/build.sh build
mkdir -p "$out"
export VERSION NFPM_ARCH="$GOARCH"
for p in deb rpm; do
	"$NFPM" package --config packaging/nfpm.yaml --packager "$p" --target "$out/"
done
ls -1 "$out"
