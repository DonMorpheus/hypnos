/* Userspace loader: load/pin/unpin lab eBPF persist. Root required. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "persist.skel.h"

#define PINDIR "/sys/fs/bpf/fieldnotes"
#define PIN_LINK PINDIR "/link_exec"
#define PIN_STATS PINDIR "/stats"

static int libbpf_print(enum libbpf_print_level lvl, const char *fmt, va_list ap)
{
	if (lvl > LIBBPF_WARN)
		return 0;
	return vfprintf(stderr, fmt, ap);
}

static int do_load(void)
{
	struct persist_bpf *skel;
	int err;

	if (geteuid() != 0) {
		fprintf(stderr, "need root\n");
		return 1;
	}
	libbpf_set_print(libbpf_print);
	(void)umask(077);
	if (mkdir(PINDIR, 0700) && errno != EEXIST) {
		perror(PINDIR);
		return 1;
	}

	skel = persist_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "open/load failed\n");
		return 1;
	}
	err = persist_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "attach failed: %d\n", err);
		persist_bpf__destroy(skel);
		return 1;
	}
	unlink(PIN_LINK);
	unlink(PIN_STATS);
	err = bpf_link__pin(skel->links.on_exec, PIN_LINK);
	if (err) {
		fprintf(stderr, "pin link: %s\n", strerror(-err));
		persist_bpf__destroy(skel);
		return 1;
	}
	err = bpf_map__pin(skel->maps.stats, PIN_STATS);
	if (err) {
		fprintf(stderr, "pin map: %s\n", strerror(-err));
		persist_bpf__destroy(skel);
		return 1;
	}
	/* drop FD; kernel keeps the program because of the pin */
	skel->links.on_exec = NULL;
	persist_bpf__destroy(skel);
	printf("loaded and pinned %s\n", PINDIR);
	return 0;
}

static int do_unload(void)
{
	if (geteuid() != 0) {
		fprintf(stderr, "need root\n");
		return 1;
	}
	if (unlink(PIN_LINK) && errno != ENOENT)
		perror(PIN_LINK);
	if (unlink(PIN_STATS) && errno != ENOENT)
		perror(PIN_STATS);
	if (rmdir(PINDIR) && errno != ENOENT)
		perror(PINDIR);
	printf("unpinned %s\n", PINDIR);
	return 0;
}

static int do_stat(void)
{
	int fd;
	__u32 k;
	__u64 v;

	fd = bpf_obj_get(PIN_STATS);
	if (fd < 0) {
		fprintf(stderr, "not loaded (no %s)\n", PIN_STATS);
		return 1;
	}
	for (k = 0; k < 2; k++) {
		v = 0;
		if (bpf_map_lookup_elem(fd, &k, &v))
			perror("lookup");
		else
			printf("%s=%llu\n", k == 0 ? "exec" : "knock",
			       (unsigned long long)v);
	}
	close(fd);
	return 0;
}

int main(int argc, char **argv)
{
	const char *cmd = argc > 1 ? argv[1] : "stat";

	if (!strcmp(cmd, "load"))
		return do_load();
	if (!strcmp(cmd, "unload"))
		return do_unload();
	if (!strcmp(cmd, "stat") || !strcmp(cmd, "status"))
		return do_stat();
	fprintf(stderr, "usage: %s load|unload|stat\n", argv[0]);
	return 2;
}
