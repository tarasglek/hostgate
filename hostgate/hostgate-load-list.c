/* hostgate-load-list.c - sync the pinned hostgate `names` map from a names file, then set cfg[0].enforce=1.
 * Raw bpf(2) syscalls, no libbpf.
 *
 * usage: hostgate-load-list <pindir-or-names-map> <namesfile>
 *   pindir:   directory holding the pins `names` and `cfg`   (e.g. /sys/fs/bpf/hostgate)
 *   map file: the `names` pin itself; `cfg` is its sibling   (e.g. /sys/fs/bpf/hostgate/names)
 *
 * Order: validate the whole file -> add missing names -> delete extra names -> enforce=1.
 * A name present in both the old and the new list is never absent from the map at any moment.
 * exit 0 ok, 1 invalid input or bpf error (map untouched if the input was invalid), 2 usage.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/bpf.h>

#define KEYSZ 128	/* must equal KEYSZ in hostgate.bpf.c: key = name, NUL padded; names are at most KEYSZ-1 long */
#define MAXFILE (4u << 20)

typedef struct { char b[KEYSZ]; } key_t_;

static int bpf(int cmd, union bpf_attr *a) { return (int)syscall(__NR_bpf, cmd, a, sizeof *a); }

static int obj_get(const char *path, uint32_t flags)
{
	union bpf_attr a; memset(&a, 0, sizeof a);
	a.pathname = (uintptr_t)path; a.file_flags = flags;
	return bpf(BPF_OBJ_GET, &a);
}
static int mlookup(int fd, const void *k, void *v)
{
	union bpf_attr a; memset(&a, 0, sizeof a);
	a.map_fd = fd; a.key = (uintptr_t)k; a.value = (uintptr_t)v;
	return bpf(BPF_MAP_LOOKUP_ELEM, &a);
}
static int mupdate(int fd, const void *k, const void *v)
{
	union bpf_attr a; memset(&a, 0, sizeof a);
	a.map_fd = fd; a.key = (uintptr_t)k; a.value = (uintptr_t)v; a.flags = BPF_ANY;
	return bpf(BPF_MAP_UPDATE_ELEM, &a);
}
static int mdelete(int fd, const void *k)
{
	union bpf_attr a; memset(&a, 0, sizeof a);
	a.map_fd = fd; a.key = (uintptr_t)k;
	return bpf(BPF_MAP_DELETE_ELEM, &a);
}
static int mnext(int fd, const void *k, void *nk)
{
	union bpf_attr a; memset(&a, 0, sizeof a);
	a.map_fd = fd; a.key = (uintptr_t)k; a.next_key = (uintptr_t)nk;
	return bpf(BPF_MAP_GET_NEXT_KEY, &a);
}

static int die(const char *what, const char *arg)
{
	fprintf(stderr, "hostgate-load-list: %s%s%s%s%s\n", what, arg ? " " : "", arg ? arg : "",
		errno ? ": " : "", errno ? strerror(errno) : "");
	return 1;
}

/* a name is dot-separated labels [a-z0-9]([a-z0-9-]*[a-z0-9])?, 1..KEYSZ-1 bytes (no uppercase, no trailing dot) */
static int valid_name(const char *s, size_t n)
{
	size_t i, ls = 0;
	if (n == 0 || n > KEYSZ - 1) return 0;
	for (i = 0; i <= n; i++) {
		char c = i < n ? s[i] : '.';
		if (c == '.') {
			if (i == ls || s[ls] == '-' || s[i - 1] == '-') return 0;
			ls = i + 1;
		} else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
			return 0;
	}
	return 1;
}

static int cmpkey(const void *a, const void *b) { return memcmp(a, b, KEYSZ); }

static int has(const key_t_ *sorted, size_t n, const key_t_ *k)
{
	return n && bsearch(k, sorted, n, sizeof *k, cmpkey) != NULL;
}

/* read the names file into a sorted, deduplicated key array; every line is validated before returning */
static int load_names(const char *path, key_t_ **out, size_t *nout)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	struct stat st;
	char *buf, *p, *end;
	key_t_ *keys;
	size_t n = 0, cap = 0, len = 0, line = 0;
	ssize_t r;

	if (fd < 0) return die("open", path);
	if (fstat(fd, &st) || st.st_size < 0 || (uint64_t)st.st_size > MAXFILE) { errno = st.st_size > 0 ? EFBIG : errno; return die("stat", path); }
	buf = malloc(st.st_size + 1);
	if (!buf) return die("malloc", NULL);
	while ((r = read(fd, buf + len, st.st_size - len)) > 0) len += r;
	if (r < 0) return die("read", path);
	close(fd);
	buf[len] = 0;
	if (len && buf[len - 1] != '\n') { errno = 0; return die("names file is not LF-terminated (truncated?):", path); }
	cap = len / 2 + 1;
	keys = calloc(cap, sizeof *keys);
	if (!keys) return die("calloc", NULL);
	for (p = buf; p < buf + len; p = end + 1) {
		end = memchr(p, '\n', buf + len - p);
		line++;
		if (!valid_name(p, end - p)) {
			char msg[64]; snprintf(msg, sizeof msg, "invalid name on line %zu of", line);
			errno = 0; return die(msg, path);
		}
		memcpy(keys[n].b, p, end - p);	/* calloc'd: rest is NUL padding */
		n++;
	}
	qsort(keys, n, sizeof *keys, cmpkey);
	{ size_t i, m = 0; for (i = 0; i < n; i++) if (!m || cmpkey(&keys[m - 1], &keys[i])) keys[m++] = keys[i]; n = m; }
	*out = keys; *nout = n;
	free(buf);
	return 0;
}

static int delete_extras(int fd, const key_t_ *have, size_t nhave, const key_t_ *want, size_t nwant, size_t *removed)
{
	size_t i;
	for (i = 0; i < nhave; i++)
		if (!has(want, nwant, &have[i])) {
			if (mdelete(fd, &have[i]) && errno != ENOENT) return die("BPF_MAP_DELETE_ELEM", have[i].b);
			(*removed)++;
		}
	return 0;
}

int main(int argc, char **argv)
{
	char names_path[4096], cfg_path[4096], *slash;
	struct stat st;
	key_t_ *want = NULL, *have = NULL, k, nk;
	size_t nwant = 0, nhave = 0, hcap = 0, i, added = 0, removed = 0, kept;
	int extras_done = 0;
	int nfd, cfd, rc;
	union bpf_attr a;
	struct bpf_map_info mi;
	uint32_t zero = 0, one = 1;

	if (argc != 3) { fprintf(stderr, "usage: hostgate-load-list <pindir-or-names-map> <namesfile>\n"); return 2; }
	if (stat(argv[1], &st)) return die("stat", argv[1]);
	if (S_ISDIR(st.st_mode)) {
		snprintf(names_path, sizeof names_path, "%s/names", argv[1]);
		snprintf(cfg_path, sizeof cfg_path, "%s/cfg", argv[1]);
	} else {
		snprintf(names_path, sizeof names_path, "%s", argv[1]);
		snprintf(cfg_path, sizeof cfg_path, "%s", argv[1]);
		slash = strrchr(cfg_path, '/');
		if (slash) strcpy(slash + 1, "cfg"); else strcpy(cfg_path, "cfg");
	}

	if (load_names(argv[2], &want, &nwant)) return 1;	/* nothing touched yet */

	nfd = obj_get(names_path, 0);
	if (nfd < 0) return die("BPF_OBJ_GET", names_path);
	cfd = obj_get(cfg_path, 0);
	if (cfd < 0) return die("BPF_OBJ_GET", cfg_path);

	memset(&a, 0, sizeof a); memset(&mi, 0, sizeof mi);
	a.info.bpf_fd = nfd; a.info.info_len = sizeof mi; a.info.info = (uintptr_t)&mi;
	if (bpf(BPF_OBJ_GET_INFO_BY_FD, &a)) return die("BPF_OBJ_GET_INFO_BY_FD", names_path);
	if (mi.type != BPF_MAP_TYPE_HASH || mi.key_size != KEYSZ || mi.value_size != 4) {
		errno = 0; return die("map layout mismatch (want hash, key 128, value 4):", names_path);
	}
	if (nwant > mi.max_entries) { errno = 0; return die("more names than map max_entries:", argv[2]); }

	/* snapshot the current keys; changes happen only after the iteration */
	for (rc = mnext(nfd, NULL, &nk); rc == 0; k = nk, rc = mnext(nfd, &k, &nk)) {
		if (nhave == hcap) {
			hcap = hcap ? hcap * 2 : 256;
			have = realloc(have, hcap * sizeof *have);
			if (!have) return die("realloc", NULL);
		}
		have[nhave++] = nk;
	}
	if (errno != ENOENT) return die("BPF_MAP_GET_NEXT_KEY", NULL);
	qsort(have, nhave, sizeof *have, cmpkey);

	{	/* the union must fit; if not, deleting the extras first is safe (they are not in the new list) */
		size_t fresh = 0;
		for (i = 0; i < nwant; i++) if (!has(have, nhave, &want[i])) fresh++;
		if (nhave + fresh > mi.max_entries) {
			if (delete_extras(nfd, have, nhave, want, nwant, &removed)) return 1;
			extras_done = 1;
		}
	}
	for (i = 0; i < nwant; i++)
		if (!has(have, nhave, &want[i])) {
			if (mupdate(nfd, &want[i], &one)) return die("BPF_MAP_UPDATE_ELEM", want[i].b);
			added++;
		}
	if (!extras_done && delete_extras(nfd, have, nhave, want, nwant, &removed)) return 1;
	kept = nwant - added;

	if (mupdate(cfd, &zero, &one)) return die("set cfg[0].enforce", cfg_path);
	{ uint32_t v = 0; if (mlookup(cfd, &zero, &v) || v != 1) { errno = 0; return die("cfg[0] did not read back as 1", NULL); } }
	printf("hostgate-load-list: +%zu -%zu =%zu names=%zu enforce=1\n", added, removed, kept, nwant);
	return 0;
}
