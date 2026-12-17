#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# dpkg's order of two versions: `dpkg --compare-versions`. A version
# dpkg warns about is "invalid".
echo "# dpkg $(dpkg-query -W -f='${Version}' dpkg) --compare-versions"
tab=$(printf '\t')
while IFS="$tab" read -r a b; do
	if [ -n "$(dpkg --compare-versions "$a" eq "$b" 2>&1)" ]; then
		echo invalid
	elif dpkg --compare-versions "$a" lt "$b"; then
		echo -1
	elif dpkg --compare-versions "$a" gt "$b"; then
		echo 1
	else
		echo 0
	fi
done
