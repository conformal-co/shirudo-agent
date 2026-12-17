#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Run in the VM as root: docker run latency without a plugin, with the
# NRI plugin and with shirudo-runc. The plugin is moved aside for the
# runs without it and put back on any exit. Exits non-zero when a
# container fails.
set -euo pipefail
N=${N:-30}
P=/usr/libexec/docker/nri-plugins/10-shirudo
OFF=$(mktemp -d /root/shirudo-latency.XXXXXX)/10-shirudo
fails=0

restore() {
	if [ -e "$OFF" ]; then
		mv "$OFF" "$P"
		systemctl restart docker
	fi
	rmdir "$(dirname "$OFF")"
}
trap restore EXIT

plugin() { # on|off
	if [ "$1" = off ]; then mv "$P" "$OFF"; else mv "$OFF" "$P"; fi
	systemctl restart docker
	sleep 2
}

t() { # label, docker args...
	local l=$1 bad=0 s e i
	shift
	docker run --rm "$@" docker.io/library/alpine:3 true >/dev/null 2>&1 || : # warm
	s=$(date +%s%N)
	for i in $(seq "$N"); do
		docker run --rm "$@" docker.io/library/alpine:3 true >/dev/null || bad=$((bad + 1))
	done
	e=$(date +%s%N)
	printf "%-44s %7.1f ms/container (N=%d, %d failed)\n" "$l" "$(echo "($e-$s)/$N/1000000" | bc -l)" "$N" "$bad"
	fails=$((fails + bad))
}

[ -x "$P" ] || { echo "FAIL $P missing" >&2; exit 1; }
plugin off
t "docker run, runc, no plugin"
t "docker run, shirudo-runc wrapper" --runtime shirudo
plugin on
t "docker run, runc, NRI plugin injecting"
t "docker run, runc, NRI plugin, opted out" --label shirudo.dev/inject=false
for r in 1 2; do
	plugin off
	t "docker run, runc, no plugin (repeat $r)"
	plugin on
	t "docker run, runc, NRI plugin injecting (repeat $r)"
	t "docker run, shirudo-runc wrapper (repeat $r)" --runtime shirudo
done
[ "$fails" -eq 0 ] || { echo "FAIL $fails containers failed"; exit 1; }
echo "all containers ran"
