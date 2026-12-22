// hostgate-log.c - print hostgate events (one JSON line each) from the pinned ring buffer. usage: hostgate-log [PIN_DIR]
// Runs until killed; exits 1 if the ring buffer cannot be opened or polling fails (e.g. SIGTERM exits 0 via the default action).
// An event is struct hdr + the first bytes of the flow (first segment at stage 0, reassembled bytes at stage 1), printed as "hex".
// A name-only event (pad == EV_NAME: stage-0 drop_name under n:drop_name) is struct hdr + KEYSZ name bytes, printed as "name" (no "hex").
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "hostgate-verdicts.h"

struct hdr { __u64 ts; __u8 saddr[16]; __u16 sport, dport; __u32 exp; __u16 len, plen; __u8 verdict, stage, segs, pad; };
#define EV_NAME 1
#define EV_HELD 2
#define EV_RESENT 3
#define KEYSZ 128	/* must equal KEYSZ in hostgate.bpf.c */

/* the name as a JSON string: printable ASCII as is (\" and \\ escaped), any other byte as \u00XX (one code point per byte) */
static void json_name(const __u8 *b, size_t n)
{
	putchar('"');
	for (size_t i = 0; i < n && b[i]; i++) {
		if (b[i] == '"' || b[i] == '\\') printf("\\%c", b[i]);
		else if (b[i] >= 0x20 && b[i] < 0x7f) putchar(b[i]);
		else printf("\\u%04x", b[i]);
	}
	putchar('"');
}

static int ev(void *ctx, void *data, size_t sz)
{
	struct hdr *h = data;
	const __u8 *b = (const __u8 *)(h + 1);
	char ip[64];
	size_t n = sz - sizeof *h < h->len ? sz - sizeof *h : h->len;
	static const __u8 z[12];

	(void)ctx;
	if (sz < sizeof *h) return 0;
	inet_ntop(memcmp(h->saddr + 4, z, 12) ? AF_INET6 : AF_INET, h->saddr, ip, sizeof ip);
	printf("{\"t\":%ld,\"src\":\"%s\",\"sport\":%u,\"dport\":%u,\"verdict\":\"%s\",\"stage\":%u,\"segs\":%u,\"plen\":%u,\"len\":%u",
	       (long)time(NULL), ip, ntohs(h->sport), ntohs(h->dport), h->verdict < NST ? names[h->verdict] : "?", h->stage, h->segs, h->plen, h->len);
	if (h->pad == EV_HELD) printf(",\"held\":1");
	if (h->pad == EV_RESENT) printf(",\"resent\":1");
	if (h->pad == EV_NAME) {
		printf(",\"name\":");
		json_name(b, sz - sizeof *h < KEYSZ ? sz - sizeof *h : KEYSZ);
		printf("}\n");
		fflush(stdout);
		return 0;
	}
	if (ntohs(h->dport) == 443 && n >= 9)
		printf(",\"rec\":%u,\"hs\":%u", b[3] << 8 | b[4], b[6] << 16 | b[7] << 8 | b[8]);
	printf(",\"hex\":\"");
	for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
	printf("\"}\n");
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	char path[256];
	snprintf(path, sizeof path, "%s/events", argc > 1 ? argv[1] : "/sys/fs/bpf/hostgate");
	int fd = bpf_obj_get(path);
	if (fd < 0) { perror(path); return 1; }
	struct ring_buffer *rb = ring_buffer__new(fd, ev, NULL, NULL);
	if (!rb) { perror("ring_buffer__new"); return 1; }
	for (;;) {
		int r = ring_buffer__poll(rb, -1);
		if (r < 0 && r != -EINTR) { fprintf(stderr, "hostgate-log: poll: %s\n", strerror(-r)); return 1; }
	}
}
