// SPDX-License-Identifier: MIT OR GPL-2.0
// pqscan --watch: a socket filter on an AF_PACKET/SOCK_DGRAM socket that lets
// through only TCP segments starting with a TLS ServerHello, an SSH version
// line or an SSH KEXINIT packet. Everything else is dropped in the kernel.
//
// Build: clang -O2 -g -target bpf -c bpf/watch.bpf.c -o src/watch.bpf.o
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>

#define SEC(name) __attribute__((section(name), used))

static long (*bpf_skb_load_bytes)(const void *skb, __u32 offset, void *to,
                                  __u32 len) = (void *)BPF_FUNC_skb_load_bytes;

SEC("socket")
int pq_handshakes(struct __sk_buff *skb)
{
	__u32 off;
	__u8 proto, b;
	__u16 frag;

	// SOCK_DGRAM: the data starts at the network header on every interface.
	if (skb->protocol == __builtin_bswap16(ETH_P_IP)) {
		if (bpf_skb_load_bytes(skb, 0, &b, 1) < 0 || (b >> 4) != 4)
			return 0;
		off = (b & 0xf) * 4;
		if (bpf_skb_load_bytes(skb, 6, &frag, 2) < 0 ||
		    (__builtin_bswap16(frag) & 0x1fff))
			return 0; // not the first fragment
		if (bpf_skb_load_bytes(skb, 9, &proto, 1) < 0)
			return 0;
	} else if (skb->protocol == __builtin_bswap16(ETH_P_IPV6)) {
		off = 40; // shortcut: extension headers are not followed
		if (bpf_skb_load_bytes(skb, 6, &proto, 1) < 0)
			return 0;
	} else {
		return 0;
	}
	if (proto != IPPROTO_TCP)
		return 0;
	if (bpf_skb_load_bytes(skb, off + 12, &b, 1) < 0)
		return 0;
	off += (b >> 4) * 4;

	__u8 p[6];
	if (bpf_skb_load_bytes(skb, off, p, sizeof(p)) < 0)
		return 0;
	// TLS handshake record whose first message is a ServerHello (type 2).
	if (p[0] == 0x16 && p[1] == 0x03 && p[5] == 2)
		return skb->len;
	// SSH version line, possibly followed by KEXINIT in the same segment.
	if (p[0] == 'S' && p[1] == 'S' && p[2] == 'H' && p[3] == '-')
		return skb->len;
	// SSH binary packet (length < 16 MiB) carrying KEXINIT (type 20).
	if (p[0] == 0 && p[5] == 20)
		return skb->len;
	return 0;
}

// Which process opened each outgoing TCP connection. A short connection can be
// gone from /proc by the time user space sees its handshake, so the kernel
// records the owner at connect() time.

struct bpf_map_def { // aya's legacy map definition
	__u32 type, key_size, value_size, max_entries, map_flags, id, pinning;
};

struct owner {
	__u32 pid;
	char comm[16];
};

struct conn { // addresses as IPv6, IPv4 mapped; ports in host order
	__u8 local[16];
	__u8 remote[16];
	__u16 lport, rport;
};

// Socket -> owner, from connect() until the connection is established.
struct bpf_map_def SEC("maps") CONNECTING = {
	BPF_MAP_TYPE_LRU_HASH, sizeof(__u64), sizeof(struct owner), 16384, 0, 0, 0,
};
// Established connection -> owner, read by user space.
struct bpf_map_def SEC("maps") OWNERS = {
	BPF_MAP_TYPE_LRU_HASH, sizeof(struct conn), sizeof(struct owner), 65536, 0, 0, 0,
};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value,
                                   __u64 flags) = (void *)BPF_FUNC_map_update_elem;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)BPF_FUNC_map_delete_elem;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)BPF_FUNC_get_current_pid_tgid;
static long (*bpf_get_current_comm)(void *buf, __u32 size) = (void *)BPF_FUNC_get_current_comm;

// The sock/inet_sock_set_state record (include/trace/events/sock.h, Linux 4.16+).
struct set_state {
	__u64 common;
	const void *skaddr;
	int oldstate, newstate;
	__u16 sport, dport, family, protocol;
	__u8 saddr[4], daddr[4], saddr_v6[16], daddr_v6[16];
};

#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT 2
#define TCP_CLOSE 7

SEC("tracepoint/sock/inet_sock_set_state")
int pq_owners(struct set_state *ctx)
{
	if (ctx->protocol != IPPROTO_TCP)
		return 0;
	__u64 sk = (__u64)ctx->skaddr;
	if (ctx->oldstate == TCP_CLOSE && ctx->newstate == TCP_SYN_SENT) {
		// Inside connect(): the current task owns the socket, but it has
		// no source port yet.
		struct owner o = {.pid = bpf_get_current_pid_tgid() >> 32};
		bpf_get_current_comm(o.comm, sizeof(o.comm));
		bpf_map_update_elem(&CONNECTING, &sk, &o, BPF_ANY);
	} else if (ctx->oldstate == TCP_SYN_SENT && ctx->newstate == TCP_ESTABLISHED) {
		struct owner *o = bpf_map_lookup_elem(&CONNECTING, &sk);
		if (!o)
			return 0;
		struct conn c = {.lport = ctx->sport, .rport = ctx->dport};
		__builtin_memcpy(c.local, ctx->saddr_v6, 16);
		__builtin_memcpy(c.remote, ctx->daddr_v6, 16);
		bpf_map_update_elem(&OWNERS, &c, o, BPF_ANY);
		bpf_map_delete_elem(&CONNECTING, &sk);
	}
	return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
