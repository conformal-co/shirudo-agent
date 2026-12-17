#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# The agent end to end on this host, changing nothing: a real inventory
# (which only reads), the catalog and the records of testdata/e2e
# published signed to a test registry (zot, the OCI 1.1 referrers API,
# on a random port of 127.0.0.1) with a throwaway key, and
# test/stub/shirudo in the place of shirudo, which answers upstream's
# bpm commands, keeps a list and loads nothing. It checks what the agent
# would have shirudo do:
#
#   1. a first pass fetches and verifies, and installs what the host
#      needs, each by `bpm install oci://...:<version>-<variant>`;
#   2. an inventory that was cut short unloads nothing, and says so;
#   3. a registry out of reach unloads nothing: what was verified decides;
#   4. counters that cannot be read keep a package in audit, so do
#      audit hits, and approve --enforce replaces the audit build with
#      the enforce build;
#   5. a package that fails to install fails the pass (run --once exits
#      1) and the next pass installs it;
#   6. a denial uninstalls; a second pass changes nothing.
#
#   test/stub-e2e.sh AGENT
#
# Needs sudo (the inventory reads other users' processes), docker and
# python3. It expects the host of the fixture's kind: Ubuntu 24.04 with
# a 6.8 kernel before 6.8.0-151.151; elsewhere step 1 says what it found.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
agent=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
. "$here/../scripts/images.sh"
dir=$(sudo mktemp -d /tmp/shield-lab-agent-e2e.XXXXXX)
log=$(mktemp /tmp/shield-lab-agent-e2e-log.XXXXXX)
tools=$(mktemp -d /tmp/shield-lab-agent-e2e-tools.XXXXXX)
reg=shield-lab-agent-reg-e2e-$$
trap 'sudo rm -rf "$dir"; rm -rf "$log" "$tools"; docker rm -f "$reg" > /dev/null 2>&1 || true' EXIT
# A free high port, bound once: the registry is stopped and started again.
port=$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
docker run -d --cpus=2 --name "$reg" -p "127.0.0.1:$port:5000" "$ZOT_IMAGE" > /dev/null
docker run --rm --cpus=2 --network none --user "$(id -u):$(id -g)" -v "$here/..:/src:ro" -v "$tools:/out" -w /src \
	-e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOTOOLCHAIN=local -e GOFLAGS=-mod=vendor -e CGO_ENABLED=0 \
	"$GO_IMAGE" go build -o /out/publish ./test/publish
sleep 2
(cd "$here/.." && "$tools/publish" -registry "oci://127.0.0.1:$port/lab" -keys "$tools/data-keys.pem")
sudo cp "$tools/data-keys.pem" "$dir/data-keys.pem"
sudo cp "$here/stub/shirudo" "$dir/shirudo"
# The inventory's worker runs as nobody: the binary is where it can run.
sudo cp "$agent" "$dir/shirudo-agent"
agent=$dir/shirudo-agent
sudo chmod 755 "$dir" "$agent"
sudo chmod -R go-w "$dir"
policy() { # promote_after
	printf '[auto]\npromote_after = "%s"\n[registry]\nurl = "oci://127.0.0.1:%s/lab"\nkeys = "%s"\n' \
		"$1" "$port" "$dir/data-keys.pem" | sudo tee "$dir/policy.toml" > /dev/null
}
policy 7d
st=$dir/state
common="--state $st/state.json --sbom $st/sbom.json --view $st/registry.json --policy $dir/policy.toml --shirudo $dir/shirudo"
run() { sudo env SHIRUDO_STUB_DIR="$dir" "$agent" "$@"; }
installed() { sudo python3 -I -c 'import json,sys; print(" ".join(sorted(p["name"] for p in json.load(open(sys.argv[1])))))' "$dir/installed.json"; }
tag() { sudo python3 -I -c 'import json,sys
for p in json.load(open(sys.argv[1])):
    if p["name"] == sys.argv[2]: print(p["version"])' "$dir/installed.json" "$1"; }
mode() { case "$(tag "$1")" in *-audit) echo audit ;; "") echo none ;; *) echo enforce ;; esac; }
rc=0
ok() { echo "  ok: $1"; }
bad() { echo "  FAILED: $1"; rc=1; }
expect() { # what, got, want
	if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got '$2', want '$3'"; fi
}
# shellcheck disable=SC2086
pass() { run run --once $common 2> "$log" || { echo "  (run --once exited $?)"; grep -i "fail\|error\|not fetched" "$log" | head -5 | sed "s/^/    log: /"; return 1; }; }
# shellcheck disable=SC2086
plan() { run plan --text $common; }

echo "1. first pass"
pass || bad "the first pass failed: $(tail -3 "$log")"
sed -n '1,40p' "$log" | sed 's/^/    /'
want="cve-2024-14040 exec-guard"
expect "loaded" "$(installed)" "$want"
expect "exec-guard starts in audit" "$(mode exec-guard)" audit
sudo grep -q "^bpm install oci://127.0.0.1:$port/lab/exec-guard:2.0.1-.*-audit$" "$dir/calls.log" &&
	ok "installed by bpm install oci://...:<version>-<variant>" || bad "no bpm install by tag: $(sudo cat "$dir/calls.log")"
# A host with more files than the walk's budget is not read to its end,
# and says so; that is no failure, and nothing is unloaded for it.
plan | grep -A8 'Not read to the end' | grep '^  [a-z]' | grep -v '\[' | sed 's/^/    not read to the end:/' || true
if plan | grep -q '^Desired state:'; then ok "plan prints"; else bad "plan does not print"; fi
# With containers running, a pass has shirudo attach what waits for
# their files.
if [ -n "$(docker ps -q 2>/dev/null)" ]; then
	sudo grep -q '^upatch reconcile$' "$dir/calls.log" && ok "containers: upatch reconcile was run" ||
		bad "containers run and upatch reconcile was not"
fi

echo "2. an inventory cut short"
sudo cp "$st/sbom.json" "$dir/full-sbom.json"
sudo python3 -I - "$st/sbom.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
props = d["metadata"]["component"]["properties"]
for p in props:
    if p["name"] == "shirudo:complete": p["value"] = "no"
props.append({"name": "shirudo:gap", "value": "worker: timed out after 1m0s"})
d["components"] = [c for c in d["components"] if c["type"] == "container"]
json.dump(d, open(sys.argv[1], "w"))
PY
# shellcheck disable=SC2086
out=$(run apply $common 2>&1) || bad "apply on a short inventory failed: $out"
expect "nothing unloaded" "$(installed)" "$want"
echo "$out" | grep -q '^  host: .*worker: timed out after 1m0s' && ok "the plan names the scope and the gap" || bad "the plan does not name the gap: $out"
echo "$out" | grep -q 'Not known, so left as it is' && ok "the plan says what it does not know" || bad "no 'Not known' section: $out"
sudo cp "$dir/full-sbom.json" "$st/sbom.json"

echo "3. a registry out of reach"
docker stop "$reg" > /dev/null
# shellcheck disable=SC2086
run run --once $common 2> "$log" || true
expect "nothing unloaded" "$(installed)" "$want"
grep -q 'registry oci://127.0.0.1' "$log" && ok "the agent says the registry is out of reach" || bad "not said: $(cat "$log")"
docker start "$reg" > /dev/null
sleep 2

echo "4. the audit period"
policy 2s
sudo touch "$dir/counters-fail"
sleep 3
pass || bad "a pass with unreadable counters failed"
expect "counters that cannot be read: still audit" "$(mode exec-guard)" audit
grep -q 'could not be read' "$log" && ok "the plan says the counters could not be read" || bad "not said: $(cat "$log")"
sudo rm "$dir/counters-fail"
echo 4 | sudo tee "$dir/audited-exec-guard" > /dev/null
pass || bad "a pass with audit hits failed"
expect "audit hits: still audit" "$(mode exec-guard)" audit
# shellcheck disable=SC2086
run approve --state $st/state.json --view $st/registry.json --enforce exec-guard > /dev/null
pass || bad "the pass after approve --enforce failed"
expect "approve --enforce" "$(mode exec-guard)" enforce
sudo grep -q "^bpm uninstall exec-guard$" "$dir/calls.log" && ok "the audit build was uninstalled for the enforce build" ||
	bad "no uninstall before the enforce build"

echo "5. a package that fails to load"
# shellcheck disable=SC2086
run deny --state $st/state.json --view $st/registry.json exec-guard > /dev/null
pass || bad "the pass after the denial failed"
expect "6. a denial unloads" "$(installed)" "cve-2024-14040"
# shellcheck disable=SC2086
run approve --state $st/state.json --view $st/registry.json exec-guard > /dev/null
sudo touch "$dir/install-fail-exec-guard"
if pass; then bad "run --once exited 0 on a failed install"; else ok "run --once exits non-zero on a failed install"; fi
sudo rm "$dir/install-fail-exec-guard"
pass || bad "the pass after the failure failed"
expect "loaded at the next pass" "$(installed)" "$want"
calls=$(sudo wc -l "$dir/calls.log" | cut -d' ' -f1)
pass || bad "the pass after that failed"
changes=$(sudo tail -n +"$((calls + 1))" "$dir/calls.log" | grep -c '^bpm \(install\|uninstall\)' || true)
expect "a second pass changes nothing" "$changes" 0

echo "state directory:"
sudo sh -c "stat -c '    %a %U %n' $st $st/*"
[ $rc = 0 ] && echo "stub end-to-end: all ok" || echo "stub end-to-end: FAILED"
exit $rc
