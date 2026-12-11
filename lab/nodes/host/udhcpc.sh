#!/bin/sh
# shellcheck disable=SC2154  # interface, ip, mask, router and dns come from udhcpc
# udhcpc event script, so behaviour doesn't depend on the image's default one.
# udhcpc sets: interface, ip, mask (prefix length), router, dns.
case "$1" in
  deconfig)
    ip addr flush dev "$interface"
    ;;
  bound|renew)
    current=$(ip -4 -o addr show dev "$interface" | awk '{print $4}')
    if [ "$current" != "$ip/${mask:-24}" ]; then
      ip addr flush dev "$interface"
      ip addr add "$ip/${mask:-24}" dev "$interface"
    fi
    for r in $router; do
      ip route replace default via "$r" dev "$interface"
      break
    done
    : > /etc/resolv.conf
    for d in $dns; do echo "nameserver $d" >> /etc/resolv.conf; done
    date +%s%N > /run/udhcpc.lease  # dhcp-restart.sh waits for this to change
    ;;
esac
exit 0
