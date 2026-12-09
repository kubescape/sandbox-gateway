#!/bin/sh
# control.sh FACTORY: runs control.yaml with FACTORY, sends pods a and b 200 plain HTTP requests
# each at once through it, prints both summaries, and stops it. Exits 0 even when answers are wrong.
set -eu
sed "s/FACTORY/$1/" /etc/netns/control.yaml >/tmp/control.yaml
setpriv --reuid=101 --regid=101 --clear-groups --inh-caps=-all --bounding-set=-all,+sys_admin -- \
  envoy-netns-launch --inh-caps +sys_admin --ambient-caps +sys_admin -- envoy -c /tmp/control.yaml --disable-hot-restart --log-level warn >/tmp/control.log 2>&1 &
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
