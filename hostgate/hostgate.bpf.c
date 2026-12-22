// hostgate.bpf.c - cgroup_skb/ingress listener filter: drop first segments whose TLS SNI / HTTP Host is not allowed.
// Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c hostgate.bpf.c -o hostgate.bpf.o
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>

#ifndef COUNT_OTHER
#define COUNT_OTHER 1
#endif
#ifndef TLS_EXTS
#define TLS_EXTS 64
#endif

#define WIN 4096
#define SEG 2048	/* most bytes taken by one load; a follow-up segment is joined in up to two loads */
#define MAXSEG 4
#define M (WIN - 1)
#define KEYSZ 128

enum {
	ST_PASS_OTHER, ST_PASS_SYN, ST_DROP_EMPTY, ST_PASS_OK, ST_DROP_NAME, ST_DROP_NOSNI,
	ST_DROP_NOTLS, ST_DROP_NOTHTTP, ST_PASS_TRUNC, ST_PASS_NOHOST,
	ST_PASS_OK2, ST_DROP_OOO, ST_DROP_TRUNC, ST_DROP_FLOW, ST_PASS_OOO,
	ST_DROP_HOLD,	/* counter only (a held first segment): never a verdict, never logged (log bit 15 is LOG_NAME) */
	ST_MAX
};

/* event header; also the reassembly state of a pending flow. An event is this header followed by h.len bytes of buf.
 * A name-only event (pad = EV_NAME, len 0) is this header followed by KEYSZ bytes: the parsed name, NUL padded. */
struct hdr {
	__u64 ts;
	__u8 saddr[16];
	__u16 sport, dport;
	__u32 exp;		/* next expected seq */
	__u16 len, plen;	/* bytes in buf; payload length of the first segment */
	__u8 verdict, stage, segs, pad;
};
#define EV_NAME 1
#define EV_HELD 2	/* pad of a stage-0 pass_trunc event: this first segment was held (dropped). Without it the connection reached the server undecided */
#define EV_RESENT 3	/* same: a held flow was let through, by a retransmit or because its bytes were evicted */
#define LOG_NAME (1u << 15)	/* tcfg[1] bit: name-only event for a stage-0 drop_name (the full one, bit ST_DROP_NAME, wins) */
struct fkey { __u8 saddr[16]; __u16 sport, dport; };
/* mode 4 (hold): a flow whose first segment had no name yet. HELD = that segment is stored in `pend` and was dropped (no child exists), DENY = judged and
 * denied, PASS = judged and allowed (or let through). base = seq of the first held byte: an entry whose base is 64 KiB or more away from a segment belongs to
 * an older connection on the same tuple. A timer deletes the entry HELD_NS after insertion (a request sock lives ~63 s with the default tcp_synack_retries). */
enum { H_HELD = 1, H_DENY, H_PASS };
struct held_val { struct bpf_timer t; __u32 base, st; };
#define HELD_NS (70ULL * 1000000000ULL)
#define CLOCK_MONOTONIC 1

struct scratch {
	struct hdr h;
	__u8 buf[WIN + SEG];
	__u8 key[KEYSZ];
	/* out-of-order bytes that were passed to the kernel (shadow, or enforce 0): seq range [olo, ohi) if oset. The kernel queues them and
	 * hands them to the socket once the hole is filled, without passing this hook again, so they can never be joined here. */
	__u32 olo, ohi, oset;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__uint(key_size, KEYSZ);
	__uint(value_size, sizeof(__u32));
} names SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, ST_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scratch);
} scratch SEC(".maps");

/* tcfg[0]: 0 = truncated first segments pass unjudged (old behaviour), 1 = shadow: judge follow-up segments, count and log, drop nothing,
 * 2 = drop on a name verdict, fail open at the limits, 3 = also drop at the limits, 4 = mode 2, and a first segment without a name is held:
 * stored and dropped at the listener when a request sock exists, so no child (no accept, no wake-up) exists until the name is judged. tcfg[1]: bit mask of verdicts to log to `events`:
 * bits 0-15 = stage 0 (listener) verdicts, bits 16-31 = stage 1 (follow-up) verdicts, bit r + 16 * stage. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u32);
} tcfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 256);
	__type(key, struct fkey);
	__type(value, struct scratch);
} pend SEC(".maps");

/* NOT an LRU: a flood that fills it degrades new flows to mode 2, it can never evict a held flow (which would hang the client) */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct fkey);
	__type(value, struct held_val);
} held SEC(".maps");

/* mode 4: sources that asked for a denied name -> expiry time (ns). While listed, a retransmitted held segment is not let through. LRU: a flood of
 * sources only makes it forget, i.e. fail open. */
#define JUNK_NS (3600ULL * 1000000000ULL)
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__uint(key_size, 16);	/* IPv4 address, zero padded; IPv6: the /64 */
	__type(value, __u64);
} junk SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u32);	/* 1 = judged, pass; 2 = judged, drop data */
} flow SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18);
} events SEC(".maps");

static __always_inline void bump(__u32 idx)
{
	__u64 *c = bpf_map_lookup_elem(&stats, &idx);
	if (c)
		(*c)++;
}

static __always_inline int done(__u32 idx)
{
	bump(idx);
	switch (idx) {
	case ST_DROP_EMPTY: case ST_DROP_NAME: case ST_DROP_NOSNI: case ST_DROP_NOTLS: case ST_DROP_NOTHTTP:
	case ST_DROP_OOO: case ST_DROP_TRUNC: case ST_DROP_FLOW: {
		__u32 z = 0;
		__u32 *e = bpf_map_lookup_elem(&cfg, &z);
		return (e && *e) ? 0 : 1;
	}
	}
	return 1;
}

static __always_inline int enforcing(void)
{
	__u32 z = 0, *e = bpf_map_lookup_elem(&cfg, &z);
	return e && *e;
}

static __always_inline __u32 b8(struct scratch *s, __u32 i) { return s->buf[i & M]; }
static __always_inline __u32 b16(struct scratch *s, __u32 i) { return (b8(s, i) << 8) | b8(s, i + 1); }
static __always_inline __u32 lc(__u32 c) { return (c >= 'A' && c <= 'Z') ? c | 0x20 : c; }

static __always_inline int lookup(struct scratch *s)
{
	return bpf_map_lookup_elem(&names, s->key) ? ST_PASS_OK : ST_DROP_NAME;
}

/* ---------------- TLS ---------------- */
enum { TR_RUN, TR_SNI, TR_VERDICT };
struct tctx { struct scratch *s; __u32 n, hard, mal, off, ext_end, res, verdict, name_off, name_len; };

#define TFAIL(c, v) do { (c)->verdict = (v); (c)->res = TR_VERDICT; return 1; } while (0)
#define NEEDC(c, o, l) do { \
		if ((o) + (l) > (c)->hard) TFAIL(c, (c)->mal ? ST_DROP_NOTLS : ST_PASS_TRUNC); \
		if ((o) + (l) > (c)->n) TFAIL(c, ST_PASS_TRUNC); \
	} while (0)

static long ext_cb(__u32 i, struct tctx *c)
{
	struct scratch *s = c->s;
	__u32 off = c->off, v, len, nl;

	if (off == c->ext_end) TFAIL(c, ST_DROP_NOSNI);
	NEEDC(c, off, 4);
	v = b16(s, off);
	len = b16(s, off + 2);
	if (off + 4 + len > c->ext_end) TFAIL(c, ST_DROP_NOTLS);
	if (v == 0) {
		/* server_name: list_len(2) type(1) len(2) name */
		if (len < 5) TFAIL(c, ST_DROP_NOTLS);
		NEEDC(c, off + 4, 5);
		if (b8(s, off + 6) != 0) TFAIL(c, ST_DROP_NOTLS);
		nl = b16(s, off + 7);
		if (5 + nl > len) TFAIL(c, ST_DROP_NOTLS);
		NEEDC(c, off + 9, nl);
		if (nl == 0 || nl > KEYSZ - 1) TFAIL(c, ST_DROP_NAME);
		if (b8(s, off + 9 + nl - 1) == '.') TFAIL(c, ST_DROP_NAME);
		c->name_off = off + 9;
		c->name_len = nl;
		c->res = TR_SNI;
		return 1;
	}
	c->off = off + 4 + len;
	return 0;
}

static __always_inline int tls(struct scratch *s, __u32 n)
{
	__u32 reclen, hello_end, off, j, nl, no;
	struct tctx c = { .s = s, .n = n, .res = TR_RUN };

	if (n >= 1 && b8(s, 0) != 0x16) return ST_DROP_NOTLS;
	if (n >= 2 && b8(s, 1) != 0x03) return ST_DROP_NOTLS;
	if (n >= 6 && b8(s, 5) != 0x01) return ST_DROP_NOTLS;
	if (n < 9) return ST_PASS_TRUNC;
	reclen = b16(s, 3);
	if (reclen > 16384 + 2048) return ST_DROP_NOTLS;
	hello_end = 9 + ((b8(s, 6) << 16) | b16(s, 7));
	c.hard = 5 + reclen;
	c.mal = 1;
	if (hello_end > c.hard)
		c.mal = 0;	/* hello continues in a later TLS record */
	else
		c.hard = hello_end;

#define NEED(o, l) do { \
		if ((o) + (l) > c.hard) return c.mal ? ST_DROP_NOTLS : ST_PASS_TRUNC; \
		if ((o) + (l) > n) return ST_PASS_TRUNC; \
	} while (0)

	NEED(43, 1);
	off = 44 + b8(s, 43);
	NEED(off, 2);
	off += 2 + b16(s, off);
	NEED(off, 1);
	off += 1 + b8(s, off);
	if (off == hello_end) return ST_DROP_NOSNI;	/* hello without extensions */
	NEED(off, 2);
	c.ext_end = off + 2 + b16(s, off);
	c.off = off + 2;
	if (c.ext_end > hello_end) return ST_DROP_NOTLS;
#undef NEED

	bpf_loop(TLS_EXTS, ext_cb, &c, 0);
	if (c.res == TR_VERDICT) return c.verdict;
	if (c.res != TR_SNI) {
		if (c.off == c.ext_end) return ST_DROP_NOSNI;
		return ST_PASS_TRUNC;	/* more than TLS_EXTS extensions before SNI: fail open */
	}
	nl = c.name_len;
	no = c.name_off;
	__builtin_memset(s->key, 0, KEYSZ);
	for (j = 0; j < KEYSZ - 1; j++) {
		if (j >= nl) break;
		s->key[j] = lc(b8(s, no + j));
	}
	return lookup(s);
}

/* ---------------- HTTP ---------------- */
enum { SC_RUN, SC_FOUND, SC_NOHOST, SC_END };
struct scan { struct scratch *s; __u32 n; __u32 pos; __u32 res; };

static long scan_cb(__u32 i, struct scan *c)
{
	struct scratch *s = c->s;
	__u32 n = c->n, p, ch;

	if (b8(s, i) != '\n') return 0;
	p = i + 1;
	if (p >= n) { c->res = SC_END; return 1; }
	ch = b8(s, p);
	if (ch == '\n') { c->res = SC_NOHOST; return 1; }
	if (ch == '\r') {
		if (p + 1 >= n) { c->res = SC_END; return 1; }
		if (b8(s, p + 1) == '\n') { c->res = SC_NOHOST; return 1; }
		return 0;
	}
	if (p + 5 > n) { c->res = SC_END; return 1; }
	if ((ch | 0x20) == 'h' && (b8(s, p + 1) | 0x20) == 'o' && (b8(s, p + 2) | 0x20) == 's' &&
	    (b8(s, p + 3) | 0x20) == 't' && b8(s, p + 4) == ':') {
		c->pos = p + 5;
		c->res = SC_FOUND;
		return 1;
	}
	return 0;
}

enum { HC_RUN, HC_DONE, HC_TRUNC, HC_LONG };
struct hcopy { struct scratch *s; __u32 n, q, inb, res, len; };

static long hcopy_cb(__u32 j, struct hcopy *c)
{
	struct scratch *s = c->s;
	__u32 ch;

	if (c->q + j >= c->n) { c->res = HC_TRUNC; return 1; }
	ch = b8(s, c->q + j);
	if (ch == '\r' || ch == '\n' || ch == ' ' || ch == '\t' || (ch == ':' && !c->inb)) {
		c->res = HC_DONE; c->len = j; return 1;
	}
	if (j >= KEYSZ - 1) { c->res = HC_LONG; return 1; }
	if (ch == '[') c->inb = 1;
	if (ch == ']') c->inb = 0;
	{
		__u64 idx = j;
		asm volatile("%0 &= %1" : "+r"(idx) : "i"(KEYSZ - 1));	/* keep the mask: clang drops it, the verifier needs it */
		s->key[idx] = lc(ch);
	}
	return 0;
}

static __always_inline int http(struct scratch *s, __u32 n)
{
	__u32 w, q, j, ch, k;
	struct scan sc = { .s = s, .n = n, .pos = 0, .res = SC_RUN };

	if (n < 4) {
		ch = b8(s, 0);
		if (ch == 'G' || ch == 'P' || ch == 'H' || ch == 'D' || ch == 'O' || ch == 'C' || ch == 'T')
			return ST_PASS_TRUNC;
		return ST_DROP_NOTHTTP;
	}
	w = (b8(s, 0) << 24) | (b8(s, 1) << 16) | (b8(s, 2) << 8) | b8(s, 3);
	switch (w) {
	case 0x47455420: /* GET  */ case 0x504f5354: /* POST */ case 0x48454144: /* HEAD */
	case 0x50555420: /* PUT  */ case 0x44454c45: /* DELE */ case 0x4f505449: /* OPTI */
	case 0x50415443: /* PATC */ case 0x434f4e4e: /* CONN */ case 0x54524143: /* TRAC */
		break;
	default:
		return ST_DROP_NOTHTTP;
	}
	bpf_loop(n, scan_cb, &sc, 0);
	if (sc.res == SC_NOHOST)
		return ST_PASS_NOHOST;
	if (sc.res != SC_FOUND)
		return ST_PASS_TRUNC;

	q = sc.pos;
	for (k = 0; k < 8; k++) {
		if (q >= n) return ST_PASS_TRUNC;
		ch = b8(s, q);
		if (ch != ' ' && ch != '\t') break;
		q++;
	}
	__builtin_memset(s->key, 0, KEYSZ);
	{
		struct hcopy hc = { .s = s, .n = n, .q = q, .inb = 0, .res = HC_RUN, .len = 0 };
		bpf_loop(KEYSZ, hcopy_cb, &hc, 0);
		if (hc.res == HC_TRUNC) return ST_PASS_TRUNC;
		if (hc.res == HC_LONG) return ST_DROP_NAME;
		j = hc.len;
	}
	if (j == 0) return ST_DROP_NAME;
	return lookup(s);
}

static __always_inline __u32 tget(__u32 i)
{
	__u32 *v = bpf_map_lookup_elem(&tcfg, &i);
	return v ? *v : 0;
}

static __always_inline void emit_f(struct scratch *s, __u32 r, __u32 stage, __u8 pad)
{
	__u32 sz;

	if (!((tget(1) >> (r + (stage ? 16 : 0))) & 1))
		return;
	s->h.ts = bpf_ktime_get_ns();
	s->h.verdict = r;
	s->h.stage = stage;
	s->h.pad = pad;
	sz = s->h.len;
	if (sz > WIN)
		sz = WIN;
	bpf_ringbuf_output(&events, s, sizeof(struct hdr) + sz, 0);
}

static __always_inline void emit(struct scratch *s, __u32 r, __u32 stage) { emit_f(s, r, stage, 0); }

/* stage-0 drop_name, name only: no bytes, so it is cheap enough to log every one by default */
static __always_inline void emit_name(struct scratch *s)
{
	struct hdr *e = bpf_ringbuf_reserve(&events, sizeof(struct hdr) + KEYSZ, 0);

	if (!e)
		return;
	__builtin_memcpy(e, &s->h, sizeof(struct hdr));
	e->ts = bpf_ktime_get_ns();
	e->verdict = ST_DROP_NAME;
	e->stage = 0;
	e->len = 0;
	e->pad = EV_NAME;
	__builtin_memcpy((__u8 *)(e + 1), s->key, KEYSZ);
	bpf_ringbuf_submit(e, 0);
}

/* an event without bytes (segs 0, len 0) */
static __always_inline void emit_bare(const struct fkey *k, __u32 seq, __u32 plen, __u32 r, __u32 stage, __u8 pad)
{
	__u32 z = 0;
	struct scratch *s = bpf_map_lookup_elem(&scratch, &z);

	if (!s)
		return;
	__builtin_memcpy(s->h.saddr, k->saddr, 16);
	s->h.sport = k->sport;
	s->h.dport = k->dport;
	s->h.exp = seq + plen;
	s->h.len = 0;
	s->h.plen = plen > 0xffff ? 0xffff : plen;
	s->h.segs = 0;
	emit_f(s, r, stage, pad);
}

static int held_expire(void *map, struct fkey *key, struct held_val *v)
{
	bpf_map_delete_elem(map, key);
	return 0;
}

static __always_inline void junk_key(__u8 *d, const struct fkey *k, int v6)
{
	__builtin_memcpy(d, k->saddr, 16);
	if (v6)
		__builtin_memset(d + 8, 0, 8);
}

/* home and loopback clients are never listed */
static __always_inline int private_src(const __u8 *a, int v6)
{
	if (v6)
		return (a[0] & 0xfe) == 0xfc || (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) || !a[0];	/* fc00::/7, fe80::/10, ::1 and mapped IPv4 */
	return a[0] == 10 || a[0] == 127 || (a[0] == 192 && a[1] == 168) || (a[0] == 172 && (a[1] & 0xf0) == 16);
}

static __always_inline void junk_add(const struct fkey *k, int v6)
{
	__u8 a[16];
	__u64 exp = bpf_ktime_get_ns() + JUNK_NS;

	if (private_src(k->saddr, v6))
		return;
	junk_key(a, k, v6);
	bpf_map_update_elem(&junk, a, &exp, BPF_ANY);
}

static __always_inline int is_junk(const struct fkey *k, int v6)
{
	__u8 a[16];
	__u64 *exp;

	junk_key(a, k, v6);
	exp = bpf_map_lookup_elem(&junk, a);
	return exp && bpf_ktime_get_ns() < *exp;
}

/* a request sock for this flow exists (a SYN cookie leaves none: a passed segment 2 would fail the cookie check and get a RST) */
static __always_inline int reqsk(struct __sk_buff *skb, const struct fkey *k, int v6)
{
	struct bpf_sock_tuple t = {};
	struct bpf_sock *r;
	int ok;

	if (!v6) {
		if (bpf_skb_load_bytes(skb, 16, &t.ipv4.daddr, 4))	/* IPv4 header: daddr at 16 */
			return 0;
		__builtin_memcpy(&t.ipv4.saddr, k->saddr, 4);
		t.ipv4.sport = k->sport;
		t.ipv4.dport = k->dport;
		r = bpf_skc_lookup_tcp(skb, &t, sizeof t.ipv4, BPF_F_CURRENT_NETNS, 0);
	} else {
		if (bpf_skb_load_bytes(skb, 24, t.ipv6.daddr, 16))	/* IPv6 header: daddr at 24 */
			return 0;
		__builtin_memcpy(t.ipv6.saddr, k->saddr, 16);
		t.ipv6.sport = k->sport;
		t.ipv6.dport = k->dport;
		r = bpf_skc_lookup_tcp(skb, &t, sizeof t.ipv6, BPF_F_CURRENT_NETNS, 0);
	}
	if (!r)
		return 0;
	ok = r->state == BPF_TCP_NEW_SYN_RECV;
	bpf_sk_release(r);
	return ok;
}

/* start holding a flow: only with a request sock; any failure (table full, timer) leaves the flow to mode 2. `pend` must already hold the bytes. */
static __always_inline int hold_start(struct __sk_buff *skb, struct fkey *k, int v6, __u32 base)
{
	struct held_val nv = {}, *hv;

	if (!reqsk(skb, k, v6))
		return 0;
	nv.base = base;
	nv.st = H_HELD;
	if (bpf_map_update_elem(&held, k, &nv, BPF_NOEXIST))
		return 0;
	hv = bpf_map_lookup_elem(&held, k);
	if (!hv)
		return 0;
	if (bpf_timer_init(&hv->t, &held, CLOCK_MONOTONIC) || bpf_timer_set_callback(&hv->t, held_expire) || bpf_timer_start(&hv->t, HELD_NS, 0)) {
		bpf_map_delete_elem(&held, k);
		return 0;
	}
	return 1;
}

SEC("cgroup_skb/ingress")
int hostgate(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;
	void *data, *end;
	struct tcphdr *tcp;
	struct scratch *s;
	struct fkey k = {};
	__u64 n64;
	__u32 hl, thl, poff, plen, n, port, z = 0, r, listen, mode = 0, seq, *fl = NULL, one = 1, two = 2, gap = 0, hold = 0, v6 = 0;
	struct held_val *hv = NULL;

	if (!sk)
		goto other;
	sk = bpf_sk_fullsock(sk);
	if (!sk)
		goto other;
	port = sk->src_port;
	if (port != 80 && port != 443)
		goto other;
	listen = sk->state == BPF_TCP_LISTEN;
	if (!listen) {
		mode = tget(0);
		if (!mode)
			goto other;
		fl = bpf_sk_storage_get(&flow, sk, 0, 0);
		if (fl && *fl == 1)
			goto other;	/* judged: the whole cost for an established flow */
	}

	data = (void *)(long)skb->data;
	end = (void *)(long)skb->data_end;
	{
		struct iphdr *ip = data;
		if ((void *)(ip + 1) > end)
			goto other;
		if (ip->version == 4) {
			if (ip->protocol != IPPROTO_TCP)
				goto other;
			hl = ip->ihl * 4;
			if (hl < 20)
				goto other;
			__builtin_memcpy(k.saddr, &ip->saddr, 4);
		} else if (ip->version == 6) {
			struct ipv6hdr *ip6 = data;
			if ((void *)(ip6 + 1) > end || ip6->nexthdr != IPPROTO_TCP)
				goto other;
			hl = 40;
			__builtin_memcpy(k.saddr, &ip6->saddr, 16);
			v6 = 1;
		} else
			goto other;
	}
	tcp = data + hl;
	if ((void *)(tcp + 1) > end)
		goto other;
	k.sport = tcp->source;
	k.dport = tcp->dest;
	seq = __builtin_bswap32(tcp->seq);
	if (listen && (tcp->syn || tcp->rst))
		return done(ST_PASS_SYN);
	thl = tcp->doff * 4;
	poff = hl + thl;
	if (skb->len <= poff) {
		if (listen)
			return done(ST_DROP_EMPTY);
		goto other;	/* ACK, FIN, RST of an established flow: no data, always pass */
	}
	plen = skb->len - poff;
	asm volatile("" : "+r"(plen));	/* hide skb->len > poff from clang: the verifier cannot derive plen >= 1 */
	if (plen < 1)
		goto other;

	if (listen && tget(0) == 4 && enforcing()) {	/* mode 4: a flow with a held entry is judged here, not passed as a new first segment */
		hold = 1;
		hv = bpf_map_lookup_elem(&held, &k);
		if (hv && seq - hv->base >= 65536) {	/* an older connection on the same tuple (or bytes before the held ones) */
			bpf_map_delete_elem(&held, &k);
			hv = NULL;
		}
		if (hv) {
			mode = 4;
			if (hv->st == H_PASS)
				goto other;
		}
	}

	if (listen && !hv) {
		n = plen > WIN ? WIN : plen;
		s = bpf_map_lookup_elem(&scratch, &z);
		if (!s)
			return 1;
		n64 = n;
		asm volatile("" : "+r"(n64));
		if (n64 < 1 || n64 > WIN)
			return 1;
		if (bpf_skb_load_bytes(skb, poff, s->buf, n64) < 0)
			return done(ST_PASS_TRUNC);
		__builtin_memcpy(s->h.saddr, k.saddr, 16);
		s->h.sport = k.sport;
		s->h.dport = k.dport;
		s->h.exp = seq + plen;
		s->h.len = n;
		s->h.plen = plen > 0xffff ? 0xffff : plen;
		s->h.segs = 1;
		s->oset = 0;
		s->key[0] = 0;	/* a drop_name before the name is copied (too long, trailing dot) logs "", not an earlier packet's name */
	} else {
		__u32 skip, take, len;

		if (fl || (hv && hv->st == H_DENY)) {	/* *fl == 2: judged, denied. The event has no bytes (segs 0, len 0); plen = this segment's payload */
			emit_bare(&k, seq, plen, ST_DROP_FLOW, 1, 0);
			return done(ST_DROP_FLOW);
		}
		s = bpf_map_lookup_elem(&pend, &k);
		if (!s) {	/* first data segment was judged on the listener */
			if (hv) {	/* held, but the bytes were evicted: let it through unjudged, like mode 2 does */
				hv->st = H_PASS;
				emit_bare(&k, seq, plen, ST_PASS_TRUNC, 0, EV_RESENT);
				return done(ST_PASS_TRUNC);
			}
			bpf_sk_storage_get(&flow, sk, &one, BPF_SK_STORAGE_GET_F_CREATE);
			goto other;
		}
		skip = s->h.exp - seq;
		if ((__s32)skip < 0) {	/* a hole before this segment: the client retransmits in order */
			__u32 end_ = seq + plen;

			emit(s, ST_DROP_OOO, 1);	/* the event shows the pending state (segs, len): this segment is not joined */
			if (mode >= 2 && enforcing())
				return done(ST_DROP_OOO);
			/* shadow (or enforce 0): a would-drop. The segment passes and the flow stays pending; remember its range */
			bump(ST_DROP_OOO);
			if (!s->oset) {
				s->olo = seq;
				s->ohi = end_;
				s->oset = 1;
			} else {
				if ((__s32)(seq - s->olo) < 0)
					s->olo = seq;
				if ((__s32)(end_ - s->ohi) > 0)
					s->ohi = end_;
			}
			return 1;
		}
		if (skip >= plen) {
			if (hv && is_junk(&k, v6)) {	/* the source asked for a denied name lately: no exception, stay held */
				bump(ST_DROP_HOLD);
				return 0;
			}
			if (hv) {
				hv->st = H_PASS;	/* the first retransmit of a held flow passes (the client may be waiting for an ACK of it); pend stays: the child judges the rest */
				emit_f(s, ST_PASS_TRUNC, 0, EV_RESENT);
			}
			goto other;			/* duplicate of bytes already seen */
		}
		len = s->h.len;
		take = plen - skip;
		if (len >= WIN)
			goto limit;
		if (take > WIN - len)
			take = WIN - len;	/* every new byte up to the window: a GRO-merged follow-up skb can carry more than SEG */
		n64 = take > SEG ? SEG : take;
		asm volatile("" : "+r"(n64));
		if (n64 < 1 || n64 > SEG)
			goto other;
		if (bpf_skb_load_bytes(skb, poff + skip, s->buf + (len & M), n64) < 0)
			goto other;
		if (take > SEG) {	/* second piece; len + SEG < WIN here, so the mask does not wrap */
			n64 = take - SEG;
			asm volatile("" : "+r"(n64));
			if (n64 < 1 || n64 > SEG)
				goto other;
			if (bpf_skb_load_bytes(skb, poff + skip + SEG, s->buf + ((len + SEG) & M), n64) < 0)
				goto other;
		}
		len += take;
		s->h.len = len > WIN ? WIN : len;
		s->h.exp = seq + plen;
		s->h.segs++;
		n = s->h.len;
		if (s->oset && (__s32)(s->h.exp - s->olo) >= 0) {
			if ((__s32)(s->h.exp - s->ohi) >= 0)
				s->oset = 0;	/* the passed out-of-order bytes came again in order: nothing is missing */
			else
				gap = 1;	/* the next bytes are queued in the kernel and will not pass here: no later segment can be joined */
		}
	}
	n64 = n;
	asm volatile("" : "+r"(n64));
	if (n64 < 1 || n64 > WIN)
		goto other;
	n = n64;
#if defined(SKIP_HTTP)
	r = (port == 443) ? tls(s, n) : ST_PASS_OK;
#elif defined(SKIP_TLS)
	r = (port == 443) ? ST_PASS_OK : http(s, n);
#else
	r = (port == 443) ? tls(s, n) : http(s, n);
#endif
	if (r == ST_DROP_NAME)
		junk_add(&k, v6);
	if (listen && !hv) {
		__u32 m = r == ST_PASS_TRUNC ? tget(0) : 0;
		if (m && plen >= WIN) {
			/* the window is already full (one GRO-merged skb): no follow-up segment will come to decide, so apply the limit now, no pending entry */
			r = m == 3 ? ST_DROP_TRUNC : ST_PASS_TRUNC;
			emit(s, r, 1);
			return done(r);
		}
		if (r == ST_DROP_NAME && (tget(1) & ((1u << ST_DROP_NAME) | LOG_NAME)) == LOG_NAME)
			emit_name(s);
		else if (r != ST_PASS_TRUNC)
			emit(s, r, 0);
		if (m)
			bpf_map_update_elem(&pend, &k, s, BPF_ANY);
		if (hold && r == ST_PASS_TRUNC && hold_start(skb, &k, v6, seq)) {
			emit_f(s, r, 0, EV_HELD);
			bump(ST_DROP_HOLD);
			return 0;
		}
		if (r == ST_PASS_TRUNC)
			emit(s, r, 0);
		return done(r);
	}
	if (r == ST_PASS_TRUNC) {
		if (s->h.len < WIN && s->h.segs < MAXSEG) {
			if (hv) {	/* held and still no name: this segment is dropped too */
				bump(ST_DROP_HOLD);
				return 0;
			}
			if (!gap)
				return done(ST_PASS_TRUNC);	/* still no name: this segment passes, the flow stays pending */
			r = ST_PASS_OOO;	/* still no name, and the rest is out of reach: unjudged */
		} else {
limit:
			r = mode == 3 ? ST_DROP_TRUNC : ST_PASS_TRUNC;
		}
	} else if (r == ST_PASS_OK)
		r = ST_PASS_OK2;
	emit(s, r, 1);
	bpf_map_delete_elem(&pend, &k);
	{
		int drop = r != ST_PASS_OK2 && r != ST_PASS_TRUNC && r != ST_PASS_NOHOST && r != ST_PASS_OOO && mode >= 2 && enforcing();
		if (hv)
			hv->st = drop ? H_DENY : H_PASS;
		else
			bpf_sk_storage_get(&flow, sk, drop ? &two : &one, BPF_SK_STORAGE_GET_F_CREATE);
		if (!drop) {
			bump(r);
			return 1;
		}
	}
	return done(r);
other:
#if COUNT_OTHER
	bump(ST_PASS_OTHER);
#endif
	return 1;
}

char _license[] SEC("license") = "Dual MIT/GPL";
