#!/bin/sh
# The netns job's node: four pods' network namespaces (a, b, c, d) wired to this container's
# namespace, which stands for the node's. Pod N has 10.99.N.2 and fd99:N::2, the node 10.99.N.1
# and fd99:N::1. The destination, netnsecho, listens on 10.99.0.1 and fd99::1 on the node and
# answers with the address it saw: a pod's own when its socket is made in the pod's namespace,
# 10.99.0.1 when it is made in the node's. netnsconnector stands in for node-agent's connector:
# a and b have connections and a link per address, as node-agent writes them; c has a link but
# no connection, and d a connection whose link points at a namespace that does not exist.
# Then Envoy runs the way the gateway runs it: as uid 101, with no capability at all and no
# new privileges, with the netns shim (run-envoy.sh loads it once the connector serves).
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
for p in a:1 b:2 c:3; do
  ln -s "/var/run/netns/${p%:*}" "$links/10.99.${p#*:}.2"
  ln -s "/var/run/netns/${p%:*}" "$links/fd99:${p#*:}::2"
done
ln -s /var/run/netns/gone "$links/10.99.4.2"
# Port 0: any of the pod's connections, each to the destination origdst answers for it.
cat >/etc/netns/conns <<'END'
10.99.1.2:0 10.99.0.1:8443
10.99.2.2:0 10.99.0.1:8443
[fd99:1::2]:0 [fd99::1]:8443
[fd99:2::2]:0 [fd99::1]:8443
10.99.4.2:0 10.99.0.1:8443
END
# The connector's directory is root's, so the gateway cannot replace the socket.
mkdir -p -m 0755 /run/kubescape-sandbox-connector
# The connector comes up after Envoy's start, so run-envoy.sh has to wait for it.
(sleep 5 && exec netnsconnector -conns /etc/netns/conns -links "$links" >>/tmp/connector.log 2>&1) &
netnsecho serve -listen '10.99.0.1:8443,[fd99::1]:8443' -cert /etc/ssl/certs/tls.crt -key /etc/ssl/certs/tls.key &
exec setpriv --reuid=101 --regid=101 --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs -- \
  sh /etc/envoy/run-envoy.sh "$@"
