#!/usr/bin/env bash
# Restart DHCP whenever eth1 comes back up (a bounce from the switch, W25).
ip -o monitor link | while read -r line; do
  case "$line" in
    *" eth1:"*"state UP"*) bash /lab/bin/dhcp-restart.sh ;;
  esac
done
