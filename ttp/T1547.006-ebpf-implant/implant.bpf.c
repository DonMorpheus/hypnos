/* Lab eBPF implant v2 — ringbuf knock + LSM hunt of bpftool.
 * Names look like systemd cgroup helpers. GPL. Authorized lab only.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

struct event {
	__u32 pid;
	__u32 uid;
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 16);
} events SEC(".maps");

/* 0 exec, 1 knock, 2 hunter (bpftool), 3 deny_bpftool flag */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __always_inline void bump(__u32 key)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &key);

	if (v)
		__sync_fetch_and_add(v, 1);
}

static __always_inline int is_wake(const char *c)
{
	return c[0] == 'f' && c[1] == 'n' && c[2] == '-' &&
	       c[3] == 'w' && c[4] == 'a' && c[5] == 'k' && c[6] == 'e';
}

static __always_inline int path_has_bpftool(const char *p)
{
	int i;

#pragma unroll
	for (i = 0; i < 48; i++) {
		if (p[i] == 'b' && p[i + 1] == 'p' && p[i + 2] == 'f' &&
		    p[i + 3] == 't' && p[i + 4] == 'o' && p[i + 5] == 'o' &&
		    p[i + 6] == 'l')
			return 1;
	}
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(sd_cg_rel, struct task_struct *p, pid_t old_pid,
	     struct linux_binprm *bprm)
{
	char comm[TASK_COMM_LEN];
	struct event *e;

	(void)p;
	(void)old_pid;
	(void)bprm;
	bump(0);
	__builtin_memset(comm, 0, sizeof(comm));
	bpf_get_current_comm(&comm, sizeof(comm));
	if (!is_wake(comm))
		return 0;

	bump(1);
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = (__u32)bpf_get_current_uid_gid();
	__builtin_memcpy(e->comm, comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(sd_bprm, struct linux_binprm *bprm)
{
	char path[72];
	__u32 k = 3;
	__u64 *deny;

	{
		const char *fn = BPF_CORE_READ(bprm, filename);

		__builtin_memset(path, 0, sizeof(path));
		if (fn)
			bpf_probe_read_kernel_str(&path, sizeof(path), fn);
	}
	if (!path_has_bpftool(path))
		return 0;
	bump(2);
	deny = bpf_map_lookup_elem(&stats, &k);
	if (deny && *deny)
		return -1; /* EPERM */
	return 0;
}
