#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Register shirudo-runc as dockerd's default runtime, for Docker < 29.2
# (from 29.2 use the NRI plugin instead). Needs Docker 23.0 or later,
# for `dockerd --validate`, and python3.
# Usage: install-runc-wrapper.sh [path/to/shirudo-runc]   (root; restarts dockerd)
#
# daemon.json is replaced only by a file dockerd has validated, the first
# copy of it stays in daemon.json.shirudo-bak whatever runs later, and a
# dockerd that does not come back gets the file it had.
set -eu
src=${1:-./shirudo-runc}
bin=/usr/local/bin/shirudo-runc
cfg=/etc/docker/daemon.json
bak=$cfg.shirudo-bak

die() {
	echo "install-runc-wrapper: $*" >&2
	exit 1
}

[ "$(id -u)" = 0 ] || die "run as root"
install -m 0755 "$src" "$bin"
"$bin" --version >/dev/null 2>&1 || die "shirudo-runc finds no runc"
mkdir -p /etc/docker
new=$(mktemp "$cfg.new.XXXXXX")
prev=$(mktemp "$cfg.prev.XXXXXX")
trap 'rm -f "$new" "$prev"' EXIT
had=no
if [ -s "$cfg" ]; then
	had=yes
	cp -p "$cfg" "$prev"
fi

# A default runtime of someone else's (nvidia, sysbox, kata) is not
# replaced: its containers would lose it.
python3 -I - "$cfg" "$new" "$bin" <<'PY' || die "daemon.json left as it was"
import json, os, sys
cfg, new, path = sys.argv[1:]
d = {}
if os.path.exists(cfg) and os.path.getsize(cfg):
    with open(cfg) as f:
        d = json.load(f)
if not isinstance(d, dict):
    sys.exit("%s is not a JSON object" % cfg)
cur = d.get("default-runtime", "runc")
if cur not in ("runc", "shirudo"):
    sys.exit('default-runtime is "%s", not runc. To keep it, register shirudo-runc by '
             'hand under "runtimes" and name the runtime it is to run as "runtime" in '
             '/etc/shirudo/runc.json, if that runtime takes runc\'s command line.' % cur)
d.setdefault("runtimes", {})["shirudo"] = {"path": path}
d["default-runtime"] = "shirudo"
with open(new, "w") as f:
    json.dump(d, f, indent=2)
    f.write("\n")
PY
dockerd --validate --config-file "$new" >/dev/null || die "dockerd refuses the new daemon.json; left as it was"

if [ "$had" = yes ] && [ ! -e "$bak" ]; then
	cp -p "$prev" "$bak"
fi
chmod 0644 "$new"
mv "$new" "$cfg"
echo "daemon.json updated; restarting docker"
if ! systemctl restart docker; then
	if [ "$had" = yes ]; then
		cp -p "$prev" "$cfg"
	else
		rm -f "$cfg"
	fi
	systemctl restart docker || die "docker does not start with the daemon.json it had either"
	die "docker did not start with shirudo-runc as its default runtime; daemon.json restored"
fi
docker info --format '{{.DefaultRuntime}}'
