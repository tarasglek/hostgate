/* hostgate-ctl.c - read the pinned hostgate counters and switch enforcement, mode and event log.
 *
 * usage: hostgate-ctl <pindir> stat          print each counter summed over CPUs, then enforce, mode, log (mask in hex)
 *        hostgate-ctl <pindir> enforce 0|1   set cfg[0].enforce (0 = count and pass)
 *        hostgate-ctl <pindir> mode 0|1|2|3|4 set tcfg[0]: 0 log only, 1 shadow (judge follow-up segments, drop nothing),
 *                                            2 drop on a name verdict, 3 also drop at the limits,
 *                                            4 mode 2, and hold a first segment without a name (no child until it is judged)
 *        hostgate-ctl <pindir> log MASK      set tcfg[1], the verdicts written to the event ring buffer. MASK is
 *                                            all | trunc | none | a number (0x.. ok) | verdict names joined by ',' or '|';
 *                                            NAME = stage 0 (listener), f:NAME = stage 1 (follow-up); bits 0-15 / 16-31
 *
 * Raw bpf(2) syscalls, no libbpf. exit 0 ok, 1 bpf/IO error, 2 usage.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/bpf.h>
#include "hostgate-verdicts.h"

static int bpf(int cmd, union bpf_attr *a) { return (int)syscall(__NR_bpf, cmd, a, sizeof *a); }

static int obj_get(const char *path)
{
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.pathname = (uint64_t)(uintptr_t)path;
	return bpf(BPF_OBJ_GET, &a);
}

static int map_op(int cmd, int fd, const void *k, void *v)
{
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.map_fd = (uint32_t)fd;
	a.key = (uint64_t)(uintptr_t)k;
	a.value = (uint64_t)(uintptr_t)v;
	return bpf(cmd, &a);
}

/* Per-CPU maps return one value per possible CPU ("0-N" in sysfs). */
static int possible_cpus(void)
{
	FILE *f = fopen("/sys/devices/system/cpu/possible", "r");
	int lo, hi;
	if (!f || fscanf(f, "%d-%d", &lo, &hi) != 2) {
		if (f) fclose(f);
		return -1;
	}
	fclose(f);
	return hi + 1;
}

/* tcfg[idx] get/set; returns 0 or -1 with errno set */
static int tcfg_op(const char *pin, int cmd, uint32_t idx, uint32_t *v)
{
	char path[4096];
	snprintf(path, sizeof path, "%s/tcfg", pin);
	int fd = obj_get(path);
	if (fd < 0) { fprintf(stderr, "hostgate-ctl: open %s: %s\n", path, strerror(errno)); return -1; }
	int r = map_op(cmd, fd, &idx, v);
	if (r) fprintf(stderr, "hostgate-ctl: %s %s: %s\n", cmd == BPF_MAP_LOOKUP_ELEM ? "lookup" : "update", path, strerror(errno));
	close(fd);
	return r;
}

static int die(const char *what, const char *path)
{
	fprintf(stderr, "hostgate-ctl: %s %s: %s\n", what, path, strerror(errno));
	return 1;
}

int main(int argc, char **argv)
{
	char path[4096];
	if (argc == 3 && !strcmp(argv[2], "stat")) {
		snprintf(path, sizeof path, "%s/stats", argv[1]);
		int fd = obj_get(path), ncpu = possible_cpus();
		if (fd < 0) return die("open", path);
		if (ncpu <= 0) return die("read", "/sys/devices/system/cpu/possible");
		uint64_t *v = calloc((size_t)ncpu, sizeof *v);
		for (uint32_t i = 0; i < NST_STAT; i++) {
			if (map_op(BPF_MAP_LOOKUP_ELEM, fd, &i, v)) return die("lookup", path);
			uint64_t sum = 0;
			for (int c = 0; c < ncpu; c++) sum += v[c];
			printf("%s %llu\n", names[i], (unsigned long long)sum);
		}
		snprintf(path, sizeof path, "%s/cfg", argv[1]);
		int cfd = obj_get(path);
		uint32_t z = 0, e;
		if (cfd < 0) return die("open", path);
		if (map_op(BPF_MAP_LOOKUP_ELEM, cfd, &z, &e)) return die("lookup", path);
		printf("enforce %u\n", e);
		uint32_t mode, mask;
		if (tcfg_op(argv[1], BPF_MAP_LOOKUP_ELEM, 0, &mode) || tcfg_op(argv[1], BPF_MAP_LOOKUP_ELEM, 1, &mask)) return 1;
		printf("mode %u\nlog 0x%x ", mode, mask);
		print_mask_names(stdout, mask);
		putchar('\n');
		return 0;
	}
	if (argc == 4 && !strcmp(argv[2], "mode") && argv[3][0] >= '0' && argv[3][0] <= '4' && !argv[3][1]) {
		uint32_t m = (uint32_t)(argv[3][0] - '0');
		if (tcfg_op(argv[1], BPF_MAP_UPDATE_ELEM, 0, &m)) return 1;
		printf("mode %u\n", m);
		return 0;
	}
	if (argc == 4 && !strcmp(argv[2], "log")) {
		uint32_t m;
		if (parse_mask(argv[3], &m)) { fprintf(stderr, "hostgate-ctl: bad log mask '%s'\n", argv[3]); return 2; }
		if (tcfg_op(argv[1], BPF_MAP_UPDATE_ELEM, 1, &m)) return 1;
		printf("log 0x%x\n", m);
		return 0;
	}
	if (argc == 4 && !strcmp(argv[2], "enforce") && (!strcmp(argv[3], "0") || !strcmp(argv[3], "1"))) {
		snprintf(path, sizeof path, "%s/cfg", argv[1]);
		int fd = obj_get(path);
		uint32_t z = 0, e = (uint32_t)atoi(argv[3]);
		if (fd < 0) return die("open", path);
		if (map_op(BPF_MAP_UPDATE_ELEM, fd, &z, &e)) return die("update", path);
		printf("enforce %u\n", e);
		return 0;
	}
	fprintf(stderr, "usage: hostgate-ctl <pindir> stat | enforce 0|1 | mode 0|1|2|3|4 | log all|trunc|none|MASK|verdict,verdict,..\n");
	return 2;
}
