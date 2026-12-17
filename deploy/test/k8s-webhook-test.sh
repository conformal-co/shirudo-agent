#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Run in the VM as root: the webhook with the CSI driver, NRI off.
# Exits non-zero when a check fails.
. "$(dirname "$0")/lib.sh"

helm upgrade shirudo "$CHART" -n "$NS" --set image.pullPolicy=Never \
	--set nri.enabled=false --set webhook.enabled=true --set csi.enabled=true \
	--set webhook.replicas=2 >/dev/null
$k -n "$NS" rollout status deploy/shirudo-webhook --timeout=120s >/dev/null
$k -n "$NS" rollout status ds/shirudo-csi --timeout=180s >/dev/null
sleep 3

cabundle() { $k get mutatingwebhookconfiguration shirudo-webhook -o jsonpath='{.webhooks[0].clientConfig.caBundle}'; }
check "caBundle set" test -n "$(cabundle)"

IN='"metadata":{"annotations":{"shirudo.dev/inject":"true"}}'
APPENV='{'$IN',"spec":{"containers":[{"name":"py","image":"'$IMG'","imagePullPolicy":"Never","env":[{"name":"PYTHONPATH","value":"/app"}]}]}}'
RESTRICTED='{'$IN',"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":1000,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"py","image":"'$IMG'","imagePullPolicy":"Never","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}'
$k delete ns baseline-apps --wait=true 2>/dev/null || :
$k create ns baseline-apps >/dev/null
$k label ns baseline-apps pod-security.kubernetes.io/enforce=baseline --overwrite >/dev/null
$k create ns restricted-apps 2>/dev/null || :
$k label ns restricted-apps pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null

# The webhook's mode is opt-in by default.
check "no annotation: pod succeeds" runpod default wpy0
check "no annotation: pod unchanged" test -z "$(annotation default wpy0)"

# The image sets PYTHONPATH=/app, which the webhook cannot see: it must
# not add PYTHONPATH, so the app still imports from /app.
check "opted in, PYTHONPATH from the image: pod succeeds" runpod default wpy "{$IN}"
check "opted in, PYTHONPATH from the image: /app kept" app_on_path
check "opted in, PYTHONPATH from the image: not patched" unpatched
check "opted in: csi volume" test "$(volume_kind default wpy)" = csi

check "PYTHONPATH in the pod spec: pod succeeds" runpod default wpy2 "$APPENV"
check "PYTHONPATH in the pod spec: merged, patch active" patched
check "PYTHONPATH in the pod spec: /app kept" app_on_path

check "baseline ns: pod succeeds" runpod baseline-apps wpy "$APPENV"
check "baseline ns: csi volume" test "$(volume_kind baseline-apps wpy)" = csi
check "restricted ns: pod succeeds" runpod restricted-apps wpy "$RESTRICTED"
check "restricted ns: csi volume" test "$(volume_kind restricted-apps wpy)" = csi

check "opt-out: pod succeeds" runpod default wpy3 '{"metadata":{"annotations":{"shirudo.dev/inject":"false"}}}'
check "opt-out: pod unchanged" test -z "$(annotation default wpy3)"

# A GitOps sync renders the caBundle empty: the webhook puts it back.
$k patch mutatingwebhookconfiguration shirudo-webhook --type=json \
	-p '[{"op":"remove","path":"/webhooks/0/clientConfig/caBundle"}]' >/dev/null
for _ in $(seq 30); do
	[ -n "$(cabundle)" ] && break
	sleep 5
done
check "caBundle restored after it was removed" test -n "$(cabundle)"

# failurePolicy Ignore: with the webhook down pods start unchanged.
$k -n "$NS" scale deploy/shirudo-webhook --replicas=0 >/dev/null
$k -n "$NS" wait --for=delete pod -l app.kubernetes.io/component=webhook --timeout=60s >/dev/null || :
t0=$(date +%s)
check "webhook down: pod succeeds" runpod default wpy4 "$APPENV"
check "webhook down: pod unchanged" test -z "$(annotation default wpy4)"
check "webhook down: admitted within 20 s" test $(($(date +%s) - t0)) -lt 20
$k -n "$NS" scale deploy/shirudo-webhook --replicas=2 >/dev/null

$k delete pod -n default wpy0 wpy wpy2 wpy3 wpy4 --wait=false >/dev/null
$k delete pod -n baseline-apps wpy --wait=false >/dev/null
$k delete pod -n restricted-apps wpy --wait=false >/dev/null
finish
