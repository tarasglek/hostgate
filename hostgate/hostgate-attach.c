// hostgate-attach.c - static loader: load hostgate.bpf.o, pin prog+maps under /sys/fs/bpf/hostgate, attach (or in-place update) cgroup link.
// usage: hostgate-attach [-o obj] [-c cgroup_dir] [-p pindir] [-e 0|1] [-m 0|1|2|3|4] [-l MASK] [-A] [-v]
// -e enforce (default 1), -m mode tcfg[0] (default 1 = shadow; 4 = hold, see README), -l log mask tcfg[1] (default "trunc" = 0x5df08100; all|trunc|none|number|NAME|f:NAME|n:drop_name,
// see hostgate-ctl). Always writes what it is given or the default: it resets enforce, mode and mask on every run.
// A pinned map whose type/key/value/max_entries differs from the object makes it fail before touching anything: rm that pin once.
// -A: load and pin only, no cgroup link (systemd attaches via BPFProgram=ingress:<pindir>/prog)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "hostgate-verdicts.h"

static int vflag;
static int plog(enum libbpf_print_level l, const char *f, va_list ap)
{
	if (l == LIBBPF_DEBUG && !vflag) return 0;
	return vfprintf(stderr, f, ap);
}

int main(int argc, char **argv)
{
	const char *obj = "hostgate.bpf.o", *cg = "/sys/fs/cgroup/hostgate", *pin = "/sys/fs/bpf/hostgate";
	int enforce = 1, opt, err, noattach = 0;
	__u32 mode = 1, mask = LOG_TRUNC;
	while ((opt = getopt(argc, argv, "o:c:p:e:m:l:Av")) != -1) {
		switch (opt) {
		case 'o': obj = optarg; break;
		case 'c': cg = optarg; break;
		case 'p': pin = optarg; break;
		case 'e': enforce = atoi(optarg); break;
		case 'm':
			if (optarg[0] < '0' || optarg[0] > '4' || optarg[1]) { fprintf(stderr, "hostgate-attach: -m must be 0, 1, 2, 3 or 4\n"); return 2; }
			mode = (__u32)(optarg[0] - '0');
			break;
		case 'l':
			if (parse_mask(optarg, &mask)) { fprintf(stderr, "hostgate-attach: bad log mask '%s'\n", optarg); return 2; }
			break;
		case 'v': vflag = 1; break;
		case 'A': noattach = 1; break;
		default: return 2;
		}
	}
	libbpf_set_print(plog);
	if (mkdir(pin, 0755) && errno != EEXIST) { perror("mkdir pin"); return 1; }

	struct bpf_object *o = bpf_object__open_file(obj, NULL);
	if (!o) { fprintf(stderr, "open %s failed: %s\n", obj, strerror(errno)); return 1; }
	struct bpf_map *m;
	char path[256];
	bpf_object__for_each_map(m, o) {
		const char *n = bpf_map__name(m);
		if (!strcmp(n, "names") || !strcmp(n, "stats") || !strcmp(n, "cfg") || !strcmp(n, "scratch") || !strcmp(n, "tcfg") || !strcmp(n, "events") || !strcmp(n, "pend") || !strcmp(n, "flow") || !strcmp(n, "held") || !strcmp(n, "junk")) {
			snprintf(path, sizeof path, "%s/%s", pin, n);
			bpf_map__set_pin_path(m, path);   /* libbpf reuses an existing pin */
		}
	}
	/* upgrade check: reusing a pin of a different shape would fail in the kernel with a bare EINVAL */
	bpf_object__for_each_map(m, o) {
		struct bpf_map_info mi = {};
		__u32 mil = sizeof mi;
		snprintf(path, sizeof path, "%s/%s", pin, bpf_map__name(m));
		int pfd = bpf_obj_get(path);
		if (pfd < 0) continue;	/* not pinned yet */
		if (bpf_obj_get_info_by_fd(pfd, &mi, &mil)) { fprintf(stderr, "hostgate-attach: info %s: %s\n", path, strerror(errno)); return 1; }
		close(pfd);
		if (mi.type != bpf_map__type(m) || mi.key_size != bpf_map__key_size(m) || mi.value_size != bpf_map__value_size(m) ||
		    mi.max_entries != bpf_map__max_entries(m)) {
			fprintf(stderr, "hostgate-attach: pinned map %s is incompatible with %s (pin: type %u key %u value %u entries %u; object: type %u key %u value %u entries %u). "
				"Remove that pin once (rm %s) and run again; its counters or state are lost.\n", path, obj, mi.type, mi.key_size, mi.value_size, mi.max_entries,
				bpf_map__type(m), bpf_map__key_size(m), bpf_map__value_size(m), bpf_map__max_entries(m), path);
			return 1;
		}
	}
	if ((err = bpf_object__load(o))) { fprintf(stderr, "load failed: %d (%s)\n", err, strerror(-err)); return 1; }

	struct bpf_program *p = bpf_object__find_program_by_name(o, "hostgate");
	int pfd = bpf_program__fd(p);
	struct bpf_prog_info pi = {}; __u32 pil = sizeof pi;
	bpf_obj_get_info_by_fd(pfd, &pi, &pil);
	printf("prog id=%u xlated_insns=%u jited_bytes=%u verified_insns=%u\n", pi.id, pi.xlated_prog_len / 8, pi.jited_prog_len, pi.verified_insns);

	/* pin maps (no-op for those already pinned by reuse) */
	bpf_object__for_each_map(m, o) {
		snprintf(path, sizeof path, "%s/%s", pin, bpf_map__name(m));
		if (access(path, F_OK) && bpf_map__pin(m, path)) fprintf(stderr, "pin %s: %s\n", path, strerror(errno));
	}
	int cfgfd = bpf_map__fd(bpf_object__find_map_by_name(o, "cfg"));
	__u32 z = 0, e = enforce;
	bpf_map_update_elem(cfgfd, &z, &e, 0);
	int tfd = bpf_map__fd(bpf_object__find_map_by_name(o, "tcfg")), one = 1;
	if (bpf_map_update_elem(tfd, &z, &mode, 0) || bpf_map_update_elem(tfd, &one, &mask, 0)) { perror("tcfg update"); return 1; }
	printf("enforce=%d mode=%u log=0x%x\n", enforce, mode, mask);

	/* pin prog atomically: pin to .new then rename over */
	char pp[256], pn[256];
	snprintf(pp, sizeof pp, "%s/prog", pin);
	snprintf(pn, sizeof pn, "%s/prog_new", pin);
	unlink(pn);
	if (bpf_obj_pin(pfd, pn)) { perror("pin prog.new"); return 1; }
	if (rename(pn, pp)) { perror("rename prog"); return 1; }

	if (noattach) { printf("pinned %s (not attached)\n", pp); return 0; }
	snprintf(path, sizeof path, "%s/link", pin);
	int lfd = bpf_obj_get(path);
	if (lfd >= 0) {
		if (bpf_link_update(lfd, pfd, NULL)) { perror("bpf_link_update"); return 1; }
		printf("updated existing link in place\n");
	} else {
		int cfd = open(cg, O_RDONLY | O_DIRECTORY);
		if (cfd < 0) { perror("open cgroup"); return 1; }
		lfd = bpf_link_create(pfd, cfd, BPF_CGROUP_INET_INGRESS, NULL);
		if (lfd < 0) { fprintf(stderr, "bpf_link_create: %s\n", strerror(errno)); return 1; }
		if (bpf_obj_pin(lfd, path)) { perror("pin link"); return 1; }
		printf("attached new link to %s\n", cg);
	}
	return 0;
}
