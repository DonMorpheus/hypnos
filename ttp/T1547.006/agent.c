/* systemd-cgroups — lab eBPF agent (load + ringbuf exec). Root. */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "event.h"
#include "implant.skel.h"

#define PINROOT "/sys/fs/bpf/systemd"
#define PINDIR  PINROOT "/se-cgroup"
#define PIN_TP  PINDIR "/link_tp"
#define PIN_LSM PINDIR "/link_lsm"
#define PIN_ST  PINDIR "/stats"
#define PIN_RB  PINDIR "/events"
#define HELPER  "/usr/lib/systemd/systemd-cgroups-helper"

static volatile sig_atomic_t stop;

static void on_sig(int s) { (void)s; stop = 1; }

static int libbpf_print(enum libbpf_print_level lvl, const char *fmt, va_list ap)
{
	if (lvl > LIBBPF_WARN)
		return 0;
	return vfprintf(stderr, fmt, ap);
}

static int mkpins(void)
{
	(void)umask(077);
	if (mkdir(PINROOT, 0700) && errno != EEXIST)
		return -errno;
	if (mkdir(PINDIR, 0700) && errno != EEXIST)
		return -errno;
	return 0;
}

static int run_helper(void)
{
	pid_t p = fork();

	if (p < 0)
		return -1;
	if (p == 0) {
		execl(HELPER, HELPER, (char *)NULL);
		_exit(127);
	}
	(void)waitpid(p, NULL, 0);
	return 0;
}

static int on_sample(void *ctx, void *data, size_t len)
{
	struct cg_event *e = data;

	(void)ctx;
	if (len < sizeof(*e))
		return 0;
	fprintf(stderr, "knock pid=%u uid=%u comm=%.16s\n", e->pid, e->uid, e->comm);
	(void)run_helper();
	return 0;
}

static int do_load_and_serve(void)
{
	struct implant_bpf *skel;
	struct ring_buffer *rb = NULL;
	struct bpf_link *lsm = NULL;
	int err;

	if (geteuid() != 0) {
		fprintf(stderr, "need root\n");
		return 1;
	}
	libbpf_set_print(libbpf_print);
	if (mkpins()) {
		perror(PINDIR);
		return 1;
	}
	skel = implant_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "open/load failed\n");
		return 1;
	}
	bpf_program__set_autoattach(skel->progs.sd_bprm, false);
	err = implant_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "attach tp failed: %d\n", err);
		implant_bpf__destroy(skel);
		return 1;
	}
	lsm = bpf_program__attach_lsm(skel->progs.sd_bprm);
	if (!lsm) {
		fprintf(stderr, "warn: LSM attach failed (tp still up)\n");
	}

	unlink(PIN_TP);
	unlink(PIN_LSM);
	unlink(PIN_ST);
	unlink(PIN_RB);
	err = bpf_link__pin(skel->links.sd_cg_rel, PIN_TP);
	if (err) {
		fprintf(stderr, "pin tp: %s\n", strerror(-err));
		goto fail;
	}
	if (lsm) {
		err = bpf_link__pin(lsm, PIN_LSM);
		if (err)
			fprintf(stderr, "warn: pin lsm: %s\n", strerror(-err));
	}
	err = bpf_map__pin(skel->maps.stats, PIN_ST);
	if (err) {
		fprintf(stderr, "pin stats: %s\n", strerror(-err));
		goto fail;
	}
	err = bpf_map__pin(skel->maps.events, PIN_RB);
	if (err) {
		fprintf(stderr, "pin ringbuf: %s\n", strerror(-err));
		goto fail;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_sample, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "ringbuf open failed\n");
		goto fail;
	}
	fprintf(stderr, "serving %s\n", PINDIR);
	while (!stop) {
		err = ring_buffer__poll(rb, 200);
		if (err == -EINTR)
			break;
	}
	ring_buffer__free(rb);
	if (lsm)
		bpf_link__destroy(lsm);
	skel->links.sd_cg_rel = NULL;
	implant_bpf__destroy(skel);
	return 0;
fail:
	if (lsm)
		bpf_link__destroy(lsm);
	implant_bpf__destroy(skel);
	return 1;
}

static int map_fd(void)
{
	return bpf_obj_get(PIN_ST);
}

static int do_stat(void)
{
	int fd = map_fd();
	__u32 k;
	__u64 v;
	const char *n[] = { "exec", "knock", "hunter", "deny" };

	if (fd < 0) {
		fprintf(stderr, "not loaded (%s)\n", PIN_ST);
		return 1;
	}
	for (k = 0; k < 4; k++) {
		v = 0;
		if (bpf_map_lookup_elem(fd, &k, &v))
			perror("lookup");
		else
			printf("%s=%llu\n", n[k], (unsigned long long)v);
	}
	close(fd);
	return 0;
}

static int do_deny(__u64 on)
{
	int fd = map_fd();
	__u32 k = 3;

	if (fd < 0) {
		fprintf(stderr, "not loaded\n");
		return 1;
	}
	if (bpf_map_update_elem(fd, &k, &on, BPF_ANY)) {
		perror("update");
		close(fd);
		return 1;
	}
	printf("deny_bpftool=%llu\n", (unsigned long long)on);
	close(fd);
	return 0;
}

static int do_unload(void)
{
	unlink(PIN_TP);
	unlink(PIN_LSM);
	unlink(PIN_ST);
	unlink(PIN_RB);
	rmdir(PINDIR);
	printf("unpinned %s\n", PINDIR);
	return 0;
}

int main(int argc, char **argv)
{
	const char *cmd = argc > 1 ? argv[1] : "serve";

	signal(SIGTERM, on_sig);
	signal(SIGINT, on_sig);
	if (!strcmp(cmd, "serve") || !strcmp(cmd, "load"))
		return do_load_and_serve();
	if (!strcmp(cmd, "stat") || !strcmp(cmd, "status"))
		return do_stat();
	if (!strcmp(cmd, "deny-on"))
		return do_deny(1);
	if (!strcmp(cmd, "deny-off"))
		return do_deny(0);
	if (!strcmp(cmd, "unload"))
		return do_unload();
	fprintf(stderr, "usage: %s serve|stat|deny-on|deny-off|unload\n", argv[0]);
	return 2;
}
