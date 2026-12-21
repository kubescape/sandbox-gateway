#!/bin/sh
# control.sh FACTORY [noshim]: runs control.yaml with FACTORY, sends pods a and b 200 plain HTTP
# requests each at once through it, prints both summaries, and stops it. With noshim Envoy runs
# without the netns shim. Exits 0 even when answers are wrong.
set -eu
sed "s/FACTORY/$1/" /etc/netns/control.yaml >/tmp/control.yaml
shim=LD_PRELOAD=/usr/local/lib/sandbox-gateway/libnetns_shim.so
[ "${2:-}" = noshim ] && shim=NO_SHIM=1
setpriv --reuid=101 --regid=101 --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs -- \
  env "$shim" NETNS_SHIM_PREFIX=/run/kubescape-sandbox/netns NETNS_SHIM_CONNECTOR=/run/kubescape-sandbox-connector/connector.sock \
  envoy -c /tmp/control.yaml --disable-hot-restart --log-level warn >/tmp/control.log 2>&1 &
pid=$!
for _ in $(seq 1 50); do
  ip netns exec a netnsecho client -proto http -addr 10.99.1.1:28443 -host 10.99.0.1:8443 -want 10.99.1.2 >/dev/null 2>&1 && break
  sleep 0.2
done
ip netns exec a netnsecho client -proto http -addr 10.99.1.1:28443 -host 10.99.0.1:8443 -n 200 -c 20 -want 10.99.1.2 >/tmp/control-a.json &
a=$!
ip netns exec b netnsecho client -proto http -addr 10.99.2.1:28443 -host 10.99.0.1:8443 -n 200 -c 20 -want 10.99.2.2 >/tmp/control-b.json &
b=$!
wait "$a" || true
wait "$b" || true
kill "$pid"
wait "$pid" 2>/dev/null || true
cat /tmp/control-a.json /tmp/control-b.json
