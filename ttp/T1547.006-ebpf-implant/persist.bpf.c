/* Lab eBPF persist — kernel-resident, no hide-pid, no C2.
 * Licensed GPL (required by some helpers). Authorized lab only.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

/* 0 = exec count, 1 = knock count (comm prefix "fn-wake") */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __always_inline void bump(__u32 key)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &key);

	if (v)
		__sync_fetch_and_add(v, 1);
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, pid_t old_pid,
	     struct linux_binprm *bprm)
{
	char comm[TASK_COMM_LEN];

	(void)old_pid;
	(void)bprm;
	bump(0);

	__builtin_memset(comm, 0, sizeof(comm));
	bpf_core_read_str(&comm, sizeof(comm), &p->comm);

	/* knock: process name starts with "fn-wake" (TASK_COMM_LEN=16) */
	if (comm[0] == 'f' && comm[1] == 'n' && comm[2] == '-' &&
	    comm[3] == 'w' && comm[4] == 'a' && comm[5] == 'k' &&
	    comm[6] == 'e')
		bump(1);
	return 0;
}
