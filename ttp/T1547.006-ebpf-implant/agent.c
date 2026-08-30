/* systemd-cgroups — lab eBPF agent. Knock handled in-process; image in memfd. Root. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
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

static volatile sig_atomic_t stop;
static char **g_argv;
static volatile unsigned long knocks_mem;

static int dbg(void)
{
	return getenv("LAB_EBPF_DEBUG") != NULL;
}

static void on_sig(int s) { (void)s; stop = 1; }

static int libbpf_print(enum libbpf_print_level lvl, const char *fmt, va_list ap)
{
	if (!dbg())
		return 0;
	if (lvl > LIBBPF_WARN)
		return 0;
	return vfprintf(stderr, fmt, ap);
}

static int is_memfd_exe(void)
{
	char buf[128];
	ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);

	if (n < 0)
		return 0;
	buf[n] = 0;
	return strstr(buf, "/memfd:") != NULL;
}

static int reexec_from_memfd(char **argv, char **envp)
{
	int src, dst;
	char tmp[4096];
	ssize_t r;

	if (is_memfd_exe())
		return 0;
	src = open("/proc/self/exe", O_RDONLY);
	if (src < 0)
		return -1;
	dst = memfd_create("sd-cg", MFD_CLOEXEC);
	if (dst < 0) {
		close(src);
		return -1;
	}
	for (;;) {
		r = read(src, tmp, sizeof(tmp));
		if (r < 0) {
			close(src);
			close(dst);
			return -1;
		}
		if (r == 0)
			break;
		if (write(dst, tmp, (size_t)r) != r) {
			close(src);
			close(dst);
			return -1;
		}
	}
	close(src);
	(void)prctl(PR_SET_NAME, "systemd", 0, 0, 0);
	fexecve(dst, argv, envp);
	close(dst);
	return -1;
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

static int on_sample(void *ctx, void *data, size_t len)
{
	(void)ctx;
	(void)data;
	if (len < sizeof(struct cg_event))
		return 0;
	/* in-process only — no fork, no file, no journal */
	knocks_mem++;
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
	(void)reexec_from_memfd(g_argv, environ);
	(void)prctl(PR_SET_NAME, "systemd", 0, 0, 0);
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
	if (dbg())
		fprintf(stderr, "serving %s memfd=%d\n", PINDIR, is_memfd_exe());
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

	g_argv = argv;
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
