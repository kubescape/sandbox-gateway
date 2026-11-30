---
type: spike
status: done
scope: repo
---

# Spike: a gateway rollout that drains (SUB-9952)

**Question.** Can the gateway DaemonSet be upgraded with no window in which node-agent's health gate fails? A normal DaemonSet rollout stops the old pod before the new one listens. Each upgrade then opens a fail-open window for `allow` pods and breaks `deny` pods.

**Answer: yes, with a surge rollout, a preStop drain, `net.ipv4.tcp_migrate_req=1` on the node, and two code changes.** Over 10 surge rollouts with request migration on or at 50 connections/s, no new connection was refused or reset and no health probe failed. Streams shorter than the drain time completed. Longer streams ended at the drain deadline, within 20 ms of it. The kill-then-start control lost 3–4 s per rollout. What is still needed:

- Request migration: without it, at 300 connections/s, the old Envoy's listener close reset 0–6 connections per rollout, and once a health probe.
- Before the chart ships: the unix sockets must not be removed by the old pod (fixed in this PR).
- Before enforce: the processor must not take over its shared sockets before its informers have synced (open).

## Setup

kind v1.33.1, one node, on colima (kernel 6.8). Everything is in `test/spike/rollout-drain/`; `run.sh` builds the images from this checkout, creates the cluster, and runs the rollouts.

The DaemonSet (`gateway.yaml`) runs these images on the host network, all built from this repo:

- the node controller image, against the real API server: node view, LDS, SDS, `gateway.sock`;
- Envoy v1.40.2 with the shipped bootstrap (`deploy/envoy/envoy.yaml`) and the node controller's listeners on 18443 and 18444;
- `processor-it` as the ext_proc server for the traffic: the processor with a stub connection table, since nothing here redirects;
- the shipped processor image on its own socket paths, opening maps pinned in the node's bpffs as node-agent would. This shows that two generations can share both the pins and the socket directory.

The socket directory `/run/kubescape-sandbox` is a hostPath shared by both generations, as in the chart. The client (`loadgen`) is a pod on the node that a `SandboxPolicy` decrypts `api.anthropic.com` for. It dials the node's ports directly, as the redirect would. Each request goes through a decrypt chain, the processor, and a mock SSE upstream. The client runs:

- 50 new TLS connections a second, one request on each;
- 4 SSE streams of 20 s and 4 of 120 s, each reopened as soon as it ends. Half use HTTP/1.1 and half HTTP/2;
- a prober like node-agent's: every 500 ms, `/healthz/envoy`, `/healthz/processor` and `/healthz/certs`, each on a new connection with a 400 ms timeout;
- every 500 ms, a check of each socket in the shared directory (connect, and GET on the health sockets).

A rollout is `kubectl rollout restart ds/gateway`. Its window runs from the restart until 5 s after the old pod is gone.

## Results

### Surge rollout, drain 30 s, 50 connections/s, `tcp_migrate_req=0` (5 rollouts)

| | per rollout | 5 rollouts |
|---|---|---|
| New connections (50/s) | 2,109–2,186, **0 failed** | 10,674, 0 failed |
| Health probes, each of 3 paths | 85–87, **0 failed** | 428 per path, 0 failed |
| 20 s streams in flight at the drain | **all completed** | 48 completed, 0 cut |
| 120 s streams in flight at the drain | cut at the deadline, **+0.01 to +0.02 s** after it | 20 cut, all at the deadline |
| Shared sockets (6) | present and answering | one 503 from the shipped processor's health socket (see criterion 3) |

Timeline of one rollout. The new pod is Ready about 4 s after the restart. The old pod's preStop stops its listeners within 3 ms. The old pod holds for 30 s, then exits. A whole rollout takes about 43 s per node. Raw output: `test/spike/rollout-drain/results/surge-fixed.txt`.

### Control: kill-then-start (5 rollouts)

Same images, `maxSurge: 0, maxUnavailable: 1`, no preStop.

| | per rollout |
|---|---|
| Outage on 18443 and 18444 | **2.8–3.9 s** |
| New connections refused | 141–200 (899 of 2,454 in total) |
| Failed health probes, each path | **6–8**. Each one would flip node-agent to fail-open |
| Streams in flight | all 8 cut at once, at SIGTERM |
| Shared sockets | refused for 1.5–3 s |

Raw output: `results/control.txt`.

### Higher rate: surge, 300 new connections/s (3 + 5 rollouts)

Same settings, the client at 300 new connections a second.

| | `tcp_migrate_req=0` (3 rollouts) | `tcp_migrate_req=1` (5 rollouts) |
|---|---|---|
| New connections | 37,384; **8 reset** (6, 2, 0), each within 25 ms after the old Envoy's drain call | 64,618; **0 failed** |
| Health probes, each path | **1 reset** on `/healthz/certs`, at the drain call; 4 timeouts (see below) | 0 failed |
| Streams | 20 s all completed; 120 s cut at the deadline | same |

The resets are the `SO_REUSEPORT` accept-queue race. Connections the kernel had already queued on the old Envoy's listen socket are reset when Envoy closes that socket. With `tcp_migrate_req=1` the kernel moves them to the new Envoy's socket. The 4 timeouts in the first `migrate=0` rollout came 6–7 s before the drain, while the new pod was starting. The laptop was then running 300 TLS handshakes a second plus a pod start. No timeout came in the 8 other runs at that rate. Raw output: `results/surge-rate300.txt`, `results/surge-rate300-migrate.txt`.

### Unpatched images (main at eb3c97e): one surge rollout

New connections, probes and streams behaved as in the patched runs. However, once the old pod exited, `xds.sock`, `extproc.sock`, `processor-health.sock` and the shipped processor's two sockets were gone from the directory. Only `gateway.sock` was left: that server is never closed, so nothing unlinks it. The node keeps working only on the connections Envoy already holds. We then restarted the new pod's Envoy container. It found no `xds.sock`, got no listeners, and refused 18444 until the pod was replaced. That is a node stuck in fail-open. Raw output: `results/main-unpatched.txt`.

## The four criteria

1. **No refused or reset new connections: pass with `tcp_migrate_req=1`.** The result was 0 of 10,674 at 50/s with migration off, and 0 of 64,618 at 300/s with it on. With it off, 300/s gave 8 resets in 37,384. The old Envoy's `POST /drain_listeners` stops its listeners and closes their sockets in the same call. The kernel then sends new connections only to the new Envoy's sockets in the `SO_REUSEPORT` group. In 1.40 a non-graceful drain also notifies the open connections (`envoy.reloadable_features.non_graceful_drain_notifies_connections`, on by default). Connections already queued on the closed socket are the exception: only request migration saves them (kernel 5.14 or later).
2. **Streams complete or end only at the drain deadline: pass.** The old Envoy keeps serving its open streams until the preStop hold ends. Every 20 s stream completed. Every 120 s stream ended 10–20 ms after the deadline: `unexpected EOF` on HTTP/1.1, and a GOAWAY then a close on HTTP/2. The cut is silent truncation, as for any Envoy exit, so the deadline must exceed the longest call we want to keep.
3. **The health endpoint never fails a 500 ms/400 ms probe: pass, with two conditions.** There were 0 failures over 428 probes per path at 50/s, and 0 over 433 at 300/s with migration. The first condition is migration: without it, one probe was reset at the drain call, the same race as in criterion 1. The second condition: `/healthz/processor` is routed to `processor-health.sock`, a path the two generations share. A new processor takes the path over at start-up, before its informers have synced. During that time it answers 503. In one rollout out of five, the direct socket check caught the shipped processor answering `503 {"reason":"policy informers have not synced"}`. Envoy's `/healthz/processor` did not, because it routes to `processor-it`, whose static policies sync at once. With the real processor behind it, that 503 would reach node-agent and open the gate. On a large cluster the informers take longer, so the window grows. The fix is to open the sockets only after the first sync (see "Code changes").
4. **Shared unix sockets and pinned maps: fail on main, pass with the fix.**
   - Sockets: `runutil.Listen` removes a stale file, then binds. Go's `UnixListener.Close` then unlinks the path, even after another process has replaced it. So the old pod's shutdown deletes the new pod's sockets: the node controller's `g.Stop` deletes `xds.sock`, and the processor's `GracefulStop` and health server delete `extproc.sock` and `processor-health.sock`. This PR calls `SetUnlinkOnClose(false)`. The stale-file removal at start-up still cleans up after a crash. `TestListenCloseKeepsTheNewSocket` fails without the line.
   - The old Envoy's connections to the old processor and node controller keep working, because a connected unix socket does not depend on the path. New connections go to whichever process bound the path last.
   - Pinned maps: two generations of the shipped processor opened the same pins read-only with no error, and both answered on their health sockets. The maps are node-agent's and neither generation creates or removes them.

## Other findings

- **Envoy needs `--disable-hot-restart`.** Hot restart binds an abstract unix socket named after the base id. Abstract sockets are per network namespace, so on the host network the new pod's Envoy fails at once: `unable to bind domain socket with base_id=0, id=0, errno=98`. `--use-dynamic-base-id` should also work (not tried). The gateway does not use hot restart.
- **No `hostPort` and no listener `containerPort`.** On the host network a declared container port becomes a host port. The scheduler then refuses the surge pod on the same node, so the rollout stalls. Measured: `0/1 nodes are available: 1 node(s) didn't have free ports for the requested pod ports` (`results/hostport.txt`).
- **Readiness must ask this pod's own Envoy.** An HTTP probe on 18444 can be answered by the old pod: both share the port. The spike's readiness probe is an exec probe. It reads `/ready` and `listener_manager.total_listeners_active` over the pod's private admin socket (`drainctl ready`).
- **The Envoy image has no curl**, and the gateway images are distroless. The spike copies a small static helper (`drainctl`) in with an init container. For the chart, a `drain` subcommand in the node controller binary would do the same with no extra image.
- **Debug ports collide on the host network.** The processor's default `--debug-addr 127.0.0.1:9102` is bound by both generations. From the code, the second one logs an error and keeps running; not checked in the logs. The chart should leave debug off.
- **`SO_REUSEPORT` across the two Envoys needs the same effective uid** (101 in both, from the image). The listeners set no `enable_reuse_port`, and Envoy's default (on) was enough.
- **Kernel load balancing during the overlap.** From the new Envoy's bind until the old one's drain call, up to 4 s here, the kernel hashes new connections across both Envoys. Connections that land on the old one are served there. A long stream opened in that window is cut at the old pod's deadline. Shrinking the window means starting the drain as soon as the new pod is Ready, which the DaemonSet controller already does.

## What the chart must set (SUB-9952, gateway DaemonSet)

```yaml
updateStrategy:
  type: RollingUpdate
  rollingUpdate: {maxSurge: 1, maxUnavailable: 0}   # maxSurge may be a percentage to roll several nodes at once
template:
  spec:
    hostNetwork: true
    terminationGracePeriodSeconds: <drain + 15>
    initContainers:
    - name: sysctl               # node-wide; a host-network pod cannot use pod sysctls
      securityContext: {privileged: true}
      command: [sh, -c, "sysctl -w net.ipv4.tcp_migrate_req=1"]
    # no ports/hostPort on any container: the surge pod must schedule beside the old one
    containers:
    - name: envoy
      args: [..., --disable-hot-restart, --drain-time-s, "<drain>", --drain-strategy, immediate]
      readinessProbe:            # this pod's Envoy, over its admin socket; not an HTTP probe of the node port
        exec: {command: [<helper>, ready]}
        periodSeconds: 1
      lifecycle:
        preStop:                 # POST /drain_listeners (stops accepting now), then hold <drain> seconds
          exec: {command: [<helper>, drain, -wait, "<drain>s"]}
    - name: node-controller      # and the processor: stay up while Envoy drains
      lifecycle: {preStop: {sleep: {seconds: <drain + 3>}}}
```

- `<drain>` is the longest call to keep across an upgrade. 30 s was measured here. LLM calls can run for minutes, so the product has to choose: a longer drain makes each node's rollout longer. With `maxSurge: 1`, nodes roll one at a time, so a rollout takes about nodes × (drain + 15 s). Use a percentage on large clusters.
- The native `sleep` preStop action needs Kubernetes 1.30 or later (on by default from 1.30). A distroless image has no `sleep` binary. DaemonSet `maxSurge` is stable since 1.25.
- `net.ipv4.tcp_migrate_req=1` is a node-wide setting. It changes one thing: when a socket in an `SO_REUSEPORT` group closes, the connections queued on it move to another socket of the group instead of being reset. Other programs on the node that use `SO_REUSEPORT` get the same behaviour, which only removes resets. Pod sysctls are refused on the host network, so it needs a privileged init container, or the node's bootstrap.
- `/run/kubescape-sandbox` stays a hostPath shared by both generations. Envoy's admin socket stays in a pod-private emptyDir.

## Code changes

- In this PR: `internal/runutil.Listen` no longer unlinks the socket on close.
- Open, needed before enforce: the processor should create `extproc.sock` and `processor-health.sock` only after its policy informers have synced, so that a new generation never answers 503 on the shared path. The node controller already publishes nothing before its view has synced, but it binds `xds.sock` and `gateway.sock` at start-up. Envoy waits there, so that does no harm.
- Optional: a `drain` and `ready` subcommand in a shipped binary, in place of the spike's `drainctl`.

## What kind cannot show

- **One node.** EKS rolls node by node. The per-node behaviour is the same, but the total rollout time and `maxSurge` percentages were not measured.
- **The kernel.** colima runs 6.8. EKS AL2023 runs 6.1 or later, which has `tcp_migrate_req`. AL2 runs 5.10, which does not. There the accept-queue resets stay, at a rate that grows with connections per second. If AL2 nodes are supported, the alternatives are an `SO_REUSEPORT` BPF program that steers new connections to the newest socket, or accepting the race (8 in 37,384 at 300/s here).
- **No node-agent, no redirect.** The client dials the node port. A real redirect sends the same SYN to the same port, so the listener side is the same. node-agent's own probe client was imitated, not run.
- **Load.** 50 and 300 connections/s on a laptop. The accept-queue race grows with the connection rate and with Envoy's accept latency under CPU pressure.
- **The real processor behind `/healthz/processor`.** Its sync window was seen on the side socket only.
