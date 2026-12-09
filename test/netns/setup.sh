#!/bin/sh
# The netns job's node: four pods' network namespaces (a, b, c, d) wired to this container's
# namespace, which stands for the node's. Pod N has 10.99.N.2 and fd99:N::2, the node 10.99.N.1
# and fd99:N::1. The destination, netnsecho, listens on 10.99.0.1 and fd99::1 on the node and
# answers with the address it saw: a pod's own when Envoy connects from the pod's namespace,
# 10.99.0.1 when it connects from the node's. a and b get a link per address, as node-agent
# writes them; c gets none, and d's points at a namespace that does not exist.
# Then Envoy runs the way the gateway runs it: as uid 101, with only CAP_SYS_ADMIN in its
# bounding set, which the image's file capability makes effective.
set -eu
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
ip link add srv0 type dummy
ip link set srv0 up
ip addr add 10.99.0.1/32 dev srv0
ip addr add fd99::1/128 dev srv0 nodad
links=/run/kubescape-sandbox/netns
rm -rf "$links"
mkdir -p "$links"
i=0
for p in a b c d; do
  i=$((i + 1))
  ip netns add "$p"
  ip link add "v$p" type veth peer name eth0 netns "$p"
  ip addr add "10.99.$i.1/24" dev "v$p"
  ip addr add "fd99:$i::1/64" dev "v$p" nodad
  ip link set "v$p" up
  ip -n "$p" link set lo up
  ip -n "$p" link set eth0 up
  ip -n "$p" addr add "10.99.$i.2/24" dev eth0
  ip -n "$p" addr add "fd99:$i::2/64" dev eth0 nodad
  ip -n "$p" route add default via "10.99.$i.1"
  ip -n "$p" -6 route add default via "fd99:$i::1"
done
for p in a:1 b:2; do
  ln -s "/var/run/netns/${p%:*}" "$links/10.99.${p#*:}.2"
  ln -s "/var/run/netns/${p%:*}" "$links/fd99:${p#*:}::2"
done
ln -s /var/run/netns/gone "$links/10.99.4.2"
netnsecho serve -listen '10.99.0.1:8443,[fd99::1]:8443' -cert /etc/ssl/certs/tls.crt -key /etc/ssl/certs/tls.key &
exec setpriv --reuid=101 --regid=101 --clear-groups --inh-caps=-all --bounding-set=-all,+sys_admin -- \
  sh /etc/envoy/run-envoy.sh "$@"
