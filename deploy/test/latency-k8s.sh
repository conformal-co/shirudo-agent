#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Run in the VM as root: pod create to Succeeded without shirudo, with
# the NRI plugin and with the webhook (csi). Prints the times; exits
# non-zero when a pod does not succeed. Leaves the chart with NRI on.
. "$(dirname "$0")/lib.sh"
N=${N:-15}

mode() {
	helm upgrade shirudo "$CHART" -n "$NS" --set image.pullPolicy=Never "$@" >/dev/null
	sleep 8
	$k -n "$NS" rollout status ds/shirudo-nri --timeout=60s >/dev/null 2>&1 || :
	$k -n "$NS" rollout status deploy/shirudo-webhook --timeout=60s >/dev/null 2>&1 || :
	sleep 3
}

t() {
	local tot=0 bad=0 i s e
	for i in $(seq "$N"); do
		s=$(date +%s%N)
		$k run "lat$i" --image=docker.io/library/alpine:3 --image-pull-policy=IfNotPresent \
			--restart=Never --command -- true >/dev/null
		$k wait --for=jsonpath='{.status.phase}'=Succeeded "pod/lat$i" --timeout=60s >/dev/null || bad=$((bad + 1))
		e=$(date +%s%N)
		tot=$((tot + e - s))
		$k delete pod "lat$i" --wait=false >/dev/null
	done
	printf "%-40s %7.1f ms/pod create->Succeeded (N=%d)\n" "$1" "$(echo "$tot/$N/1000000" | bc -l)" "$N"
	check "$1: every pod succeeded" test "$bad" -eq 0
}

k3s ctr -n k8s.io images pull docker.io/library/alpine:3 >/dev/null
trap 'mode --set nri.enabled=true --set webhook.enabled=false' EXIT
for r in 1 2; do
	mode --set nri.enabled=false --set webhook.enabled=false
	t "k3s, no shirudo (run $r)"
	mode --set nri.enabled=true --set webhook.enabled=false
	t "k3s, NRI plugin injecting (run $r)"
	mode --set nri.enabled=false --set webhook.enabled=true --set csi.enabled=true --set webhook.mode=all
	t "k3s, webhook csi (run $r)"
done
finish
