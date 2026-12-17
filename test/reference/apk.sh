#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# apk-tools' order of two versions: `apk version -t`. A string apk does
# not take as a version (`apk version --check`) is "invalid".
echo "# $(apk --version | cut -d, -f1) version -t"
tab=$(printf '\t')
while IFS="$tab" read -r a b; do
	if ! apk version -q --check "$a" > /dev/null 2>&1 || ! apk version -q --check "$b" > /dev/null 2>&1; then
		echo invalid
		continue
	fi
	case $(apk version -t "$a" "$b") in
	'<') echo -1 ;; '=') echo 0 ;; '>') echo 1 ;; *) echo invalid ;;
	esac
done
