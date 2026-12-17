# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Shared by the VM tests: each check prints "ok" or "FAIL", and finish
# exits non-zero when one failed.
set -euo pipefail
export KUBECONFIG=${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}
CHART=${CHART:-$(cd "$(dirname "$0")/../helm/shirudo" && pwd)}
NS=${NS:-shirudo-system}
IMG=docker.io/shirudo-test/pyvuln:1
k=kubectl
fails=0

ok() { echo "ok   $*"; }
fail() { echo "FAIL $*"; fails=$((fails + 1)); }

# check <description> <command...>
check() {
	local what=$1
	shift
	if "$@"; then ok "$what"; else fail "$what"; fi
}

finish() {
	if [ "$fails" -eq 0 ]; then
		echo "all checks passed"
		return 0
	fi
	echo "$fails check(s) failed"
	exit 1
}

# runpod <ns> <name> [overrides json]: runs the test image to completion
# and leaves its output in $out; returns non-zero when it did not succeed.
runpod() {
	local ns=$1 name=$2 ov=${3:-}
	$k -n "$ns" delete pod "$name" --ignore-not-found --wait=true >/dev/null 2>&1
	out=
	$k -n "$ns" run "$name" --image="$IMG" --image-pull-policy=Never --restart=Never \
		${ov:+--overrides="$ov"} >/dev/null || return 1
	if ! $k -n "$ns" wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$name" --timeout=120s >/dev/null; then
		$k -n "$ns" describe pod "$name" | tail -8
		return 1
	fi
	out=$($k -n "$ns" logs "$name")
}

# What check.py printed in the last pod.
patched() { ! grep -q 'is_pem_format patch: None' <<<"$out" && grep -q 'is_pem_format patch: ' <<<"$out"; }
unpatched() { grep -q 'is_pem_format patch: None' <<<"$out"; }
app_on_path() { grep -q 'app module from /app importable: True' <<<"$out"; }
annotation() { $k -n "$1" get pod "$2" -o jsonpath='{.metadata.annotations.shirudo\.dev/injected}'; }
volume_kind() { # ns pod -> csi|emptyDir|hostPath|""
	$k -n "$1" get pod "$2" -o json |
		python3 -I -c 'import json,sys
for v in json.load(sys.stdin)["spec"].get("volumes", []):
    if v["name"] == "shirudo-runtime":
        print(next(k for k in v if k != "name"))'
}
