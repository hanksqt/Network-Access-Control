#!/bin/sh
# wpa_cli action script: $1 interface, $2 event. A new authorization may mean a new VLAN (W25).
case "$2" in
  CONNECTED) /bin/bash /lab/bin/dhcp-restart.sh ;;
esac
exit 0
