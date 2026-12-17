#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Run in the VM as root, with the chart installed with nri.enabled: pods
# under the NRI plugin. Exits non-zero when a check fails.
. "$(dirname "$0")/lib.sh"

$k create ns restricted-apps 2>/dev/null || :
$k label ns restricted-apps pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
RESTRICTED='{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":1000,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"py","image":"'$IMG'","imagePullPolicy":"Never","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}'

# The image sets PYTHONPATH=/app: the plugin sees it and merges.
check "default ns: pod succeeds" runpod default py
check "default ns: patch active" patched
check "default ns: the image's PYTHONPATH=/app kept" app_on_path

id=$(k3s crictl ps -a --name '^py$' -q | head -1)
check "container annotated shirudo.dev/injected" \
	sh -c "k3s crictl inspect $id | grep -q '\"shirudo.dev/injected\"'"
check "runtime directory mounted read-only" \
	sh -c "k3s crictl inspect $id | python3 -I -c 'import json,sys
m=[x for x in json.load(sys.stdin)[\"info\"][\"runtimeSpec\"][\"mounts\"] if x[\"destination\"]==\"/run/shirudo-runtime\"]
sys.exit(not (m and \"ro\" in m[0].get(\"options\", [])))'"

check "restricted ns: pod succeeds" runpod restricted-apps py "$RESTRICTED"
check "restricted ns: patch active" patched

check "inject=false: pod succeeds" runpod default pyout '{"metadata":{"annotations":{"shirudo.dev/inject":"false"}}}'
check "inject=false: not patched" unpatched
check "kube-system: pod succeeds" runpod kube-system pyks
check "kube-system: not patched" unpatched
check "host network: pod succeeds" runpod default pyhn '{"spec":{"hostNetwork":true}}'
check "host network: not patched" unpatched

$k delete pod -n default py pyout pyhn --wait=false >/dev/null
$k delete pod -n kube-system pyks --wait=false >/dev/null
$k delete pod -n restricted-apps py --wait=false >/dev/null
finish
