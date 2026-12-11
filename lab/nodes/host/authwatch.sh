#!/usr/bin/env bash
# Restart DHCP after every EAP success (W25). on-auth.sh only hears CONNECTED, which wpa_cli 2.10
# never sends for a reauthentication (critical to CORP reinitialize, CoA reauthenticate), and the
# VLAN can change then too. -F follows the log across supplicant.sh restarts.
tail -n 0 -F /var/log/wpa_supplicant.log 2>/dev/null | while read -r line; do
  case "$line" in
    *CTRL-EVENT-EAP-SUCCESS*) bash /lab/bin/dhcp-restart.sh ;;
  esac
done
