/* hostgate-verdicts.h - verdict names (the stats index and the event log bit), shared by hostgate-ctl, -attach and -log. */
#ifndef HOSTGATE_VERDICTS_H
#define HOSTGATE_VERDICTS_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Order must match the ST_* enum in hostgate.bpf.c. The last one, drop_hold, is a counter only: `stat` prints all NST_STAT, the log mask knows NST. */
static const char *const names[] = {
	"pass_other", "pass_syn", "drop_empty", "pass_ok", "drop_name", "drop_nosni",
	"drop_notls", "drop_nothttp", "pass_trunc", "pass_nohost", "pass_ok2", "drop_ooo", "drop_trunc", "drop_flow", "pass_ooo",
	"drop_hold",
};
#define NST_STAT (sizeof names / sizeof *names)
#define NST (NST_STAT - 1)
/* The log mask tcfg[1] has two halves: bits 0-15 = stage 0 (listener, first segment) verdicts, bits 16-31 = stage 1 (follow-up segments).
 * emit() tests bit (verdict + 16*stage). Stage-0 drop_name & co. are ~95k events/day on a busy host: never in the default.
 * Bit 15 (LOG_NAME, "n:drop_name") = a name-only event for a stage-0 drop_name: header + the parsed name, no bytes. If the full stage-0
 * drop_name bit is set too, only the full event is written. */
#define LOG_STAGE1 16
#define LOG_NAME (1u << 15)
#define LOG_HALF ((1u << NST) - 1)
#define LOG_ALL (LOG_HALF | (LOG_HALF << LOG_STAGE1) | LOG_NAME)
_Static_assert(NST <= 15, "bit 15 is LOG_NAME");
/* default mask of `trunc` (and of hostgate-attach -l): stage-0 pass_trunc and n:drop_name + at stage 1 every name drop, pass_trunc, pass_ok2,
 * drop_ooo, drop_trunc, pass_ooo (0x5df08100) */
#define LOG_TRUNC ((1u << 8) | LOG_NAME | (((1u << 4) | (1u << 5) | (1u << 6) | (1u << 7) | (1u << 8) | (1u << 10) | (1u << 11) | (1u << 12) | (1u << 14)) << LOG_STAGE1))

/* parse a log mask: all | trunc | none | number | verdict names joined by , or |. NAME = stage 0, f:NAME = stage 1 (follow-up),
 * n:drop_name = name-only stage-0 drop_name (LOG_NAME).
 * Returns 0 and sets *out, or -1. */
static inline int parse_mask(const char *arg, uint32_t *out)
{
	char *buf = strdup(arg), *save = NULL, *tok;
	uint32_t m = 0;
	int ntok = 0;
	if (!buf || !*arg) { free(buf); return -1; }
	if (!strcmp(arg, "all")) { *out = LOG_ALL; free(buf); return 0; }
	if (!strcmp(arg, "trunc")) { *out = LOG_TRUNC; free(buf); return 0; }
	if (!strcmp(arg, "none")) { *out = 0; free(buf); return 0; }
	for (tok = strtok_r(buf, ",|", &save); tok; tok = strtok_r(NULL, ",|", &save)) {
		unsigned i, sh = 0;
		const char *n = tok;
		ntok++;
		if (!strcmp(n, "n:drop_name")) { m |= LOG_NAME; continue; }
		if (!strncmp(n, "f:", 2)) { sh = LOG_STAGE1; n += 2; }
		for (i = 0; i < NST; i++)
			if (!strcmp(n, names[i])) { m |= 1u << (i + sh); break; }
		if (i == NST) {
			char *e;
			unsigned long v = strtoul(tok, &e, 0);
			if (!*tok || *e || (v & ~(unsigned long)LOG_ALL)) { free(buf); return -1; }
			m |= (uint32_t)v;
		}
	}
	free(buf);
	if (!ntok) return -1;
	*out = m;
	return 0;
}

/* print a mask as names, stage 1 with the f: prefix ("-" if empty) */
static inline void print_mask_names(FILE *f, uint32_t m)
{
	int first = 1;
	for (unsigned i = 0; i < 2 * NST; i++) {
		if ((m >> (i < NST ? i : i - NST + LOG_STAGE1)) & 1) {
			fprintf(f, "%s%s%s", first ? "" : ",", i < NST ? "" : "f:", names[i % NST]);
			first = 0;
		}
		if (i == NST - 1 && (m & LOG_NAME)) {
			fprintf(f, "%sn:drop_name", first ? "" : ",");
			first = 0;
		}
	}
	if (first) fputc('-', f);
}


#endif
