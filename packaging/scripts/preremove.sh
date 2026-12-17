#!/bin/sh
# deb: prerm remove|upgrade|...; rpm: %preun <count> (0: last removal).
# On removal (not on an upgrade) stop and disable the agent. What it
# loaded stays loaded: shirudo owns it.
set -e
case "$1" in
remove|0) ;;
*) exit 0 ;;
esac
command -v systemctl >/dev/null 2>&1 || exit 0
systemctl --no-reload disable --now shirudo-agent.service >/dev/null 2>&1 || true
exit 0
