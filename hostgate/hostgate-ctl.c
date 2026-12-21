/* hostgate-ctl.c - read the pinned hostgate counters and switch enforcement.
 *
 * usage: hostgate-ctl <pindir> stat          print each counter summed over CPUs
 *        hostgate-ctl <pindir> enforce 0|1   set cfg[0].enforce (0 = count and pass)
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

/* Order must match the ST_* enum in hostgate.bpf.c. */
static const char *names[] = {
	"pass_other", "pass_syn", "drop_empty", "pass_ok", "drop_name", "drop_nosni",
	"drop_notls", "drop_nothttp", "pass_trunc", "pass_nohost", "pass_ok2", "drop_ooo", "drop_trunc", "drop_flow",
};
#define NST (sizeof names / sizeof *names)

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
		for (uint32_t i = 0; i < NST; i++) {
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
	fprintf(stderr, "usage: hostgate-ctl <pindir> stat | hostgate-ctl <pindir> enforce 0|1\n");
	return 2;
}
