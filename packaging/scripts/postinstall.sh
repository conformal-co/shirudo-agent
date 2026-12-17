#!/bin/sh
# deb: postinst configure [<old version>]; rpm: %post <count>.
# Enable the unit on the first install only, so an admin's disable
# survives upgrades. Never start it here: it waits for a trusted
# certificate, and the policy and the registry are shirudo-setup's.
# An upgrade restarts it where it runs.
set -e
first=0 upgrade=0
case "$1" in
configure) if [ -z "${2:-}" ]; then first=1; else upgrade=1; fi ;;
1) first=1 ;;
[2-9]*) upgrade=1 ;;
esac
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload >/dev/null 2>&1 || true
if [ "$first" = 1 ]; then
	systemctl enable shirudo-agent.service >/dev/null 2>&1 || true
elif [ "$upgrade" = 1 ]; then
	systemctl try-restart shirudo-agent.service >/dev/null 2>&1 || true
fi
exit 0
