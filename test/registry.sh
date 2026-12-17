#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# The Go tests with test registries: vet, the tests and -race in the
# pinned Go container, with
#
#   zot (OCI 1.1, the referrers API) as shield-lab-agent-reg-<pid>, and
#   registry:3 (distribution 3.1, no referrers API) in the same network
#   namespace on port 5001, to check that it is refused.
#
# Neither publishes a port: the Go container joins zot's network
# namespace and reaches both on 127.0.0.1. Everything is removed at the
# end.
#
#   test/registry.sh [go test arguments, default ./...]
set -eu
cd "$(dirname "$0")/.."
. scripts/images.sh
reg=shield-lab-agent-reg-$$
cleanup() { docker rm -f "$reg" "$reg-noref" > /dev/null 2>&1 || true; }
trap cleanup EXIT
docker run -d --cpus=2 --name "$reg" --network bridge "$ZOT_IMAGE" > /dev/null
docker run -d --cpus=2 --name "$reg-noref" --network "container:$reg" -e REGISTRY_HTTP_ADDR=127.0.0.1:5001 \
	-e REGISTRY_HTTP_DEBUG_ADDR=127.0.0.1:5002 \
	"$DISTRIBUTION_IMAGE" > /dev/null
sleep 3
args=${*:-./...}
# shellcheck disable=SC2086
docker run --rm --cpus=2 --network "container:$reg" --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src \
	-e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOTOOLCHAIN=local -e GOFLAGS=-mod=vendor -e CGO_ENABLED=1 \
	-e SHIRUDO_TEST_REGISTRY=127.0.0.1:5000 -e SHIRUDO_TEST_REGISTRY_NO_REFERRERS=127.0.0.1:5001 \
	"$GO_IMAGE" sh -c "go vet ./... && go test -count=1 $args && go test -race -count=1 $args"
