/* hostgate-verdicts.h - verdict names (the stats index and the event log bit), shared by hostgate-ctl, -attach and -log. */
#ifndef HOSTGATE_VERDICTS_H
#define HOSTGATE_VERDICTS_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Order must match the ST_* enum in hostgate.bpf.c. */
static const char *const names[] = {
	"pass_other", "pass_syn", "drop_empty", "pass_ok", "drop_name", "drop_nosni",
	"drop_notls", "drop_nothttp", "pass_trunc", "pass_nohost", "pass_ok2", "drop_ooo", "drop_trunc", "drop_flow",
};
#define NST (sizeof names / sizeof *names)
/* default mask of `trunc` (and of hostgate-attach -l): every verdict that follows a truncated first segment or is a name drop */
#define LOG_TRUNC ((1u << 4) | (1u << 5) | (1u << 6) | (1u << 7) | (1u << 8) | (1u << 10) | (1u << 11) | (1u << 12))
#define LOG_ALL ((1u << NST) - 1)

/* parse a log mask; returns 0 and sets *out, or -1 */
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
		unsigned i;
		ntok++;
		for (i = 0; i < NST; i++)
			if (!strcmp(tok, names[i])) { m |= 1u << i; break; }
		if (i == NST) {
			char *e;
			unsigned long v = strtoul(tok, &e, 0);
			if (!*tok || *e || v > LOG_ALL) { free(buf); return -1; }
			m |= (uint32_t)v;
		}
	}
	free(buf);
	if (!ntok) return -1;
	*out = m;
	return 0;
}


#endif
