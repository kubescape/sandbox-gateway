// SPDX-License-Identifier: (GPL-2.0-only OR Apache-2.0)
//
// Answers SO_ORIGINAL_DST on the gateway listener's accepted sockets from the conns table,
// following node-agent's rules: at SOL_IP a sockaddr_in for an IPv4 destination, at
// SOL_IPV6 (IP6T_SO_ORIGINAL_DST) a sockaddr_in6, an IPv4 destination in its mapped form;
// EPERM with no entry, for an entry that points back at the listener, and for an IPv6
// destination asked at SOL_IP. It does not check that the socket's local address is the
// gateway's: it answers on any address on the listener's port.
//
// The redirect rewrites the destination at connect time, in a cgroup hook, so netfilter
// has no NAT entry and the kernel has no answer to SO_ORIGINAL_DST. Envoy's stock
// original_dst listener filter asks exactly that question (at SOL_IP when the
// connection's local address is IPv4, at SOL_IPV6 when it is IPv6); with this program
// attached it gets the destination the pod was connecting to, and an ORIGINAL_DST cluster
// forwards a passthrough connection there. Envoy needs no custom filter.
//
// This copy is the integration test's stand-in. The real one belongs with the redirect
// programs, which own the conns map.
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define SOL_IP 0
#define SOL_IPV6 41
#define SO_ORIGINAL_DST 80
#define IP6T_SO_ORIGINAL_DST 80
#define AF_INET 2
#define AF_INET6 10

// The listener's port, host byte order. The loader sets it.
const volatile __u16 listen_port = 18443;

// Layout of the pinned conns map, as internal/conntable reads it.
struct conn_key {
	__u8 addr[16]; // the pod socket's address, IPv4 as v4-mapped
	__u16 port;    // host byte order
};
struct conn_val {
	__u64 cgroup;
	__u32 pid;
	__u32 binding;
	__u8 addr[16]; // original destination, IPv4 as v4-mapped
	__u16 port;    // host byte order
	__u8 pad[6];
};

// Each filled client takes 32768 entries, so this fits 16.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 524288);
	__type(key, struct conn_key);
	__type(value, struct conn_val);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} conns SEC(".maps");

static __always_inline int is_mapped(const __u8 *a)
{
	for (int i = 0; i < 10; i++)
		if (a[i])
			return 0;
	return a[10] == 0xff && a[11] == 0xff;
}

static __always_inline int same16(const __u8 *a, const __u8 *b)
{
	for (int i = 0; i < 16; i++)
		if (a[i] != b[i])
			return 0;
	return 1;
}

SEC("cgroup/getsockopt")
int origdst(struct bpf_sockopt *ctx)
{
	int v6 = ctx->level == SOL_IPV6 && ctx->optname == IP6T_SO_ORIGINAL_DST;
	if (!v6 && (ctx->level != SOL_IP || ctx->optname != SO_ORIGINAL_DST))
		return 1;
	struct bpf_sock *sk = ctx->sk;
	if (!sk || sk->src_port != listen_port)
		return 1;

	// The key is the client side of the connection: for an accepted socket, the peer. A
	// dual-stack socket holds an IPv4 peer in its mapped form already. local is the
	// socket's own address, in the same form.
	struct conn_key k = {};
	__u8 local[16] = {};
	if (sk->family == AF_INET) {
		__u32 peer = sk->dst_ip4, self = sk->src_ip4;
		k.addr[10] = k.addr[11] = local[10] = local[11] = 0xff;
		__builtin_memcpy(&k.addr[12], &peer, 4);
		__builtin_memcpy(&local[12], &self, 4);
	} else if (sk->family == AF_INET6) {
		__u32 peer[4] = {sk->dst_ip6[0], sk->dst_ip6[1], sk->dst_ip6[2], sk->dst_ip6[3]};
		__u32 self[4] = {sk->src_ip6[0], sk->src_ip6[1], sk->src_ip6[2], sk->src_ip6[3]};
		__builtin_memcpy(k.addr, peer, 16);
		__builtin_memcpy(local, self, 16);
	} else {
		return 1;
	}
	k.port = bpf_ntohs(sk->dst_port);

	// No entry: refused (EPERM), also over an answer the kernel had, as node-agent does.
	struct conn_val *v = bpf_map_lookup_elem(&conns, &k);
	if (!v)
		return 0;
	// A destination that is this listener itself would loop: refused too.
	if (v->port == listen_port && same16(v->addr, local))
		return 0;

	if (v6) {
		struct sockaddr_in6 *sa6 = ctx->optval;
		if ((void *)(sa6 + 1) > ctx->optval_end)
			return 1;
		__builtin_memset(sa6, 0, sizeof(*sa6));
		sa6->sin6_family = AF_INET6;
		sa6->sin6_port = bpf_htons(v->port);
		__builtin_memcpy(&sa6->sin6_addr, v->addr, 16);
		*(volatile __s32 *)&ctx->optlen = sizeof(*sa6);
	} else {
		// SOL_IP has no form for an IPv6 destination: refused (EPERM), as node-agent does.
		if (!is_mapped(v->addr))
			return 0;
		struct sockaddr_in *sa = ctx->optval;
		if ((void *)(sa + 1) > ctx->optval_end)
			return 1;
		sa->sin_family = AF_INET;
		sa->sin_port = bpf_htons(v->port);
		__builtin_memcpy(&sa->sin_addr, &v->addr[12], 4);
		*(volatile __s32 *)&ctx->optlen = sizeof(*sa);
	}
	// optlen and retval are two separate 4-byte stores. Left to itself the compiler merges
	// them into one 8-byte store, which the verifier refuses for this context.
	*(volatile __s32 *)&ctx->retval = 0;
	return 1;
}

char _license[] SEC("license") = "Dual BSD/GPL";
