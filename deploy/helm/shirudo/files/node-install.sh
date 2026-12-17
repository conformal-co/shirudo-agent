#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Installs shirudo on the node from /shirudo.tar.gz of the install image
# (packaging/tar), adds the operator's certificate and runs `shirudo
# init`. Runs as the node DaemonSet's init container: privileged, in the
# host's PID namespace, and everything that touches the node goes
# through nsenter into the namespaces of its PID 1.
#
# What runs as root on the node is the tarball whose SHA-256 the chart's
# values name, unpacked into a new directory under one only root can
# enter, and its install.sh at the path this script built, with the
# checksum of the tarball's member. Nothing is read from a directory
# another user can write, and no path comes from a glob.
#
#   SHIRUDO_TARBALL_SHA256   the tarball's SHA-256 (node.install.sha256)
#   /cert/cert.der           the certificate to trust, when given
set -eu

tarball=/shirudo.tar.gz
cert=/cert/cert.der
# On the node. The stamp in it names what was installed last.
state=/var/lib/shirudo-node-install

die() {
	echo "shirudo node install: $*" >&2
	exit 1
}

node() {
	nsenter -t 1 -m -u -i -n -p -- "$@"
}

sha256() {
	sha256sum | cut -d' ' -f1
}

sum=$(sha256 <"$tarball")
[ "$sum" = "${SHIRUDO_TARBALL_SHA256:-}" ] ||
	die "$tarball has SHA-256 $sum, node.install.sha256 says ${SHIRUDO_TARBALL_SHA256:-nothing}"
certsum=none
if [ -s "$cert" ]; then
	certsum=$(sha256 <"$cert")
fi
stamp="$sum $certsum"

install_node() {
	# A top-level directory alone, with a name that needs no quoting.
	top=$(tar -tzf "$tarball" | sed -e 's|^\./||' -e 's|/.*||' | sort -u)
	case "$top" in
	"" | . | .. | *[!A-Za-z0-9._-]*)
		die "$tarball must hold one top-level directory" ;;
	esac
	member=$(tar -tzf "$tarball" | grep -x -e "$top/install.sh" -e "./$top/install.sh" | head -n 1)
	[ -n "$member" ] || die "$tarball has no $top/install.sh"

	node mkdir -p -m 0700 "$state"
	[ "$(node stat -c '%u %a %F' "$state")" = "0 700 directory" ] ||
		die "$state on the node is not a directory of root's with mode 0700"
	dir=$(node mktemp -d "$state/unpack.XXXXXX")
	case "$dir" in
	"$state"/unpack.??????) ;;
	*) die "mktemp gave $dir" ;;
	esac
	trap 'node rm -rf -- "$dir"' EXIT

	node tar -xzf - -C "$dir" <"$tarball"
	script="$dir/$top/install.sh"
	node test -f "$script" -a ! -L "$script" || die "$script is not a regular file"
	[ "$(node cat "$script" | sha256)" = "$(tar -xzOf "$tarball" "$member" | sha256)" ] ||
		die "$script is not the tarball's install.sh"
	node sh "$script"

	if [ "$certsum" != none ]; then
		# shellcheck disable=SC2016
		node sh -c 'cat >"$1"' sh "$dir/cert.der" <"$cert"
		node shirudo bpm key add "$dir/cert.der"
	fi
	# shellcheck disable=SC2016
	node sh -c 'printf "%s\n" "$1" >"$2"' sh "$stamp" "$state/installed"
	node rm -rf -- "$dir"
	trap - EXIT
}

# A pod that restarts does not install again what the node already has.
if [ "$(node cat "$state/installed" 2>/dev/null || :)" = "$stamp" ] &&
	node sh -c 'command -v shirudo >/dev/null'; then
	echo "shirudo node install: $sum is installed"
else
	install_node
	echo "shirudo node install: installed $sum"
fi

node shirudo init
node systemctl enable --now shirudo-bpm-tree-sync.timer
