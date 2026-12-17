#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Static, reproducible shirudo-agent, built in the Go image of
# scripts/images.sh, pinned by digest, from empty caches and the vendored
# modules, without network.
#
#   scripts/build.sh [build]   ./shirudo-agent (GOARCH=amd64|arm64)
#   scripts/build.sh check     vet, tests, -race, of the agent and of deploy/
#   scripts/build.sh repro     two builds, compared
set -eu
cd "$(dirname "$0")/.."
. scripts/images.sh
dgo() {
	docker run --rm --cpus=2 --network none --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src \
		-e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/gopath -e GOTOOLCHAIN=local -e GOFLAGS=-mod=vendor "$@"
}
build() {
	dgo -e CGO_ENABLED=0 -e GOOS=linux -e GOARCH="${GOARCH:-amd64}" "$GO_IMAGE" \
		go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o shirudo-agent ./cmd/shirudo-agent
	sha256sum shirudo-agent
}
case "${1:-build}" in
build) build ;;
check) dgo -e CGO_ENABLED=1 "$GO_IMAGE" sh -c 'for m in . deploy; do (cd $m && go vet ./... && go test -count=1 ./... && go test -race -count=1 ./...) || exit 1; done' ;;
repro) build > /dev/null && cp shirudo-agent shirudo-agent.1 && build > /dev/null
	cmp shirudo-agent.1 shirudo-agent && rm shirudo-agent.1 && echo "reproducible: $(sha256sum shirudo-agent)" ;;
*) sed -n 's/^#   //p' "$0"; exit 2 ;;
esac
