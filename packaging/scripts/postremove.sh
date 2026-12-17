#!/bin/sh
# deb: postrm remove|purge|upgrade|...; rpm: %postun <count>.
# purge (deb only) also removes what the agent fetched and decided.
set -e
case "$1" in
remove|purge|0)
	if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi ;;
esac
if [ "$1" = purge ]; then rm -rf /var/lib/shirudo-agent; fi
exit 0
