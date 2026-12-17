#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# End-to-end accuracy of `shirudo-agent inventory` on real containers:
#
# 1. the language ecosystems against each ecosystem's own tool inside
#    the container (test/accuracy/compare.py: pip, npm, composer,
#    WordPress, mvn, go), on containers built from
#    test/accuracy/testdata/<language>;
# 2. distribution package counts against dpkg-query, rpm -qa and apk
#    info, on those, on Rocky 9 (rpm, SQLite), CentOS 7 (rpm, Berkeley
#    DB), openSUSE Leap 15 (rpm, NDB) and on nginx:alpine (apk);
# 3. the host inventoried under the hardening of the agent's systemd
#    unit (systemd-run): its packages, os-release and the kernel's
#    distro qualifier.
#
#   [RUN=ID] test/e2e.sh AGENT [--keep] [--no-start] [--no-build]
#
# Needs docker, systemd and sudo. The inventory only reads. The images are tagged
# shield-lab-agent-img-<language>; the containers of one run are named
# shield-lab-agent-ID-<test>, labelled shield-lab-agent-test=ID, run
# with --network none and publish no port; they are removed at the end
# unless --keep. ID is this shell's pid unless RUN is set, so runs side
# by side do not touch each other's containers; --no-start needs the RUN
# of the --keep run whose containers it reads. The documents go to
# OUT, by default /tmp/shield-lab-agent-e2e-ID.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
agent=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
shift
keep=0 start=1 build=1
for a in "$@"; do
	case "$a" in --keep) keep=1 ;; --no-start) start=0 ;; --no-build) build=0 ;;
	*) echo "usage: $0 AGENT [--keep] [--no-start] [--no-build]" >&2; exit 2 ;; esac
done
if [ "$start" = 0 ] && [ -z "${RUN:-}" ]; then
	echo "--no-start needs RUN, the id of the run that started the containers" >&2
	exit 2
fi
run=${RUN:-$$}
pre=shield-lab-agent-$run-
label=shield-lab-agent-test=$run
out=${OUT:-/tmp/shield-lab-agent-e2e-$run}
mkdir -p "$out"
langs="python node php java go"
tests="$langs rpm rpm-bdb rpm-ndb apk"
image() {
	case $1 in
	rpm) echo "rockylinux/rockylinux:9-minimal sleep infinity" ;;
	rpm-bdb) echo "centos:7 sleep infinity" ;;
	rpm-ndb) echo "opensuse/leap:15 sleep infinity" ;;
	apk) echo "nginx:1.27-alpine" ;;
	*) echo "shield-lab-agent-img-$1" ;;
	esac
}
cleanup() { docker ps -aq --filter "label=$label" | xargs -r docker rm -f > /dev/null; }
[ "$keep" = 1 ] && echo "containers kept: RUN=$run" || trap cleanup EXIT
if [ "$start" = 1 ]; then
	if [ "$build" = 1 ]; then
		for t in $langs; do
			docker build -q -t "shield-lab-agent-img-$t" "$here/accuracy/testdata/$t" > "$out/build-$t.log" 2>&1 ||
				{ echo "build $t failed: $out/build-$t.log" >&2; exit 1; }
		done
	fi
	for t in $tests; do
		docker rm -f "$pre$t" > /dev/null 2>&1 || true
		# shellcheck disable=SC2046
		docker run -d --cpus=2 --name "$pre$t" --label "$label" --network none $(image $t) > /dev/null
	done
	sleep 30 # the JVM takes a while to map its libraries
fi
rc=0
for t in $tests; do
	cid=$(docker inspect -f '{{.Id}}' "$pre$t")
	/usr/bin/time -f "%e s, %M KB" -o "$out/time-$t.txt" sudo "$agent" inventory --only-container "$cid" -o "$out/agent-$t.json"
	sudo chmod 644 "$out/agent-$t.json"
	echo "== $t (agent $(cat "$out/time-$t.txt"))"
done
# 1. Each ecosystem's own tool against the agent's SBOMs.
python3 -I - "$out" $tests <<'PY'
import json, sys
out, tests = sys.argv[1], sys.argv[2:]
merged, seen = None, set()
for t in tests:
    s = json.load(open("%s/agent-%s.json" % (out, t)))
    if merged is None:
        merged = dict(s, components=[])
    for c in s["components"]:
        if c["bom-ref"] not in seen:
            seen.add(c["bom-ref"])
            merged["components"].append(c)
json.dump(merged, open(out + "/agent-merged.json", "w"))
PY
SHIRUDO_E2E_PREFIX=$pre python3 -I "$here/accuracy/compare.py" "$out/agent-merged.json" | tee "$out/compare.txt" | tail -1
grep -q 'TOTAL recall.*= 100.0%' "$out/compare.txt" || rc=1
# 2. Distribution package counts.
count() { # scope-file ecosystem scope
	python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1]))
print(sum(1 for c in d["components"] if {p["name"]:p["value"] for p in c.get("properties",[])}.get("shirudo:ecosystem")==sys.argv[2]
      and {p["name"]:p["value"] for p in c.get("properties",[])}.get("shirudo:scope")==sys.argv[3]))' "$@"
}
check() { # label truth found
	if [ "$2" = "$3" ]; then echo "  $1: $2 = $3 OK"; else echo "  $1: truth $2, agent $3 MISMATCH"; rc=1; fi
}
echo "distro packages"
check "host dpkg-query" "$(dpkg-query -W -f='${db:Status-Abbrev}\n' | grep -c '^.i')" "$(count "$out/agent-python.json" deb host)"
for t in python node php java; do
	cid=$(docker inspect -f '{{.Id}}' "$pre$t")
	check "$t dpkg-query" "$(docker exec "$pre$t" dpkg-query -W -f='${db:Status-Abbrev}\n' | grep -c '^.i')" "$(count "$out/agent-$t.json" deb "$cid")"
done
for t in rpm rpm-bdb rpm-ndb; do
	cid=$(docker inspect -f '{{.Id}}' "$pre$t")
	check "$t rpm -qa" "$(docker exec "$pre$t" rpm -qa | wc -l)" "$(count "$out/agent-$t.json" rpm "$cid")"
done
cid=$(docker inspect -f '{{.Id}}' ${pre}apk)
check "apk info" "$(docker exec ${pre}apk apk info | wc -l)" "$(count "$out/agent-apk.json" apk "$cid")"
# 3. The host under the hardening of the agent's unit together with a
# filter that answers openat2 with ENOSYS (RestrictSUIDSGID=: the unit no
# longer has it, since shirudo needs openat2, but an operator's drop-in or
# an older container runtime may add one): the host must not be left
# unread, its kernel without the distro qualifier the builds bind to.
sudo systemd-run --quiet --wait --collect -p NoNewPrivileges=yes -p RestrictSUIDSGID=yes -p LockPersonality=yes \
	-p RestrictRealtime=yes -p SystemCallArchitectures=native -p UMask=0077 -p MemoryMax=1536M \
	-p "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK" \
	"$agent" inventory --no-hash --no-scan-fs -o "$out/agent-host-unit.json"
sudo chmod 644 "$out/agent-host-unit.json"
echo "host under the unit's hardening"
check "unit dpkg-query" "$(dpkg-query -W -f='${db:Status-Abbrev}\n' | grep -c '^.i')" "$(count "$out/agent-host-unit.json" deb host)"
check "unit os-release" "$(. /etc/os-release && echo "$PRETTY_NAME")" "$(python3 -I -c 'import json,sys
print(json.load(open(sys.argv[1]))["metadata"]["component"]["name"])' "$out/agent-host-unit.json")"
check "unit kernel distro" "has distro" "$(python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1]))
k=[c for c in d["components"] if c["type"]=="operating-system"]
ids=[k[0]["purl"]]+[a["purl"] for a in k[0].get("pedigree",{}).get("ancestors",[])] if k else [""]
print("has distro" if "distro=" in ids[-1] else "none: "+ids[-1])' "$out/agent-host-unit.json")"
# Every container scope was read to its end.
for t in $tests; do
	cid=$(docker inspect -f '{{.Id}}' "$pre$t")
	check "$t read to its end" yes "$(python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1]))
for c in d["components"]:
    p={x["name"]:x["value"] for x in c.get("properties",[])}
    if c["type"]=="container" and p.get("shirudo:container-id")==sys.argv[2]: print(p.get("shirudo:complete"))' "$out/agent-$t.json" "$cid")"
done
exit $rc
