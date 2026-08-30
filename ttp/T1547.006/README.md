# T1547.006 — eBPF persist (lab)

Kernel-resident program on Linux, re-attached at boot by systemd. **Authorized lab only.**

This is **not** an LKM rootkit: no `hide_pid`, no `getdents` hook, no C2 in the kernel. It is the 2026-shaped *persist primitive*: a CO-RE eBPF program **pinned** on `bpffs` so it survives the loader process dying.

Pair with the field note `docs/04-persistence/ebpf.md` in [DonMorpheus/fieldnotes](https://github.com/DonMorpheus/fieldnotes).

| File | Role |
|------|------|
| `persist.bpf.c` | `tp_btf/sched_process_exec` — counts execs; knock when `comm` starts with `fn-wake` |
| `loader.c` | `load` / `unload` / `stat` — pin `/sys/fs/bpf/fieldnotes` |
| `fieldnotes-ebpf.service` | systemd oneshot, `RemainAfterExit=` |

Needs: root (or `CAP_BPF`+`CAP_PERFMON`), BTF (`/sys/kernel/btf/vmlinux`), `clang`, `bpftool`, `libbpf`.

## Build

```bash
make
sudo install -m0755 fieldnotes-ebpf /usr/local/sbin/fieldnotes-ebpf
sudo install -m0644 fieldnotes-ebpf.service /etc/systemd/system/fieldnotes-ebpf.service
sudo systemctl daemon-reload
sudo systemctl enable --now fieldnotes-ebpf.service
```

## Operator

```text
fieldnotes-ebpf stat          # exec=… knock=…
install -m0755 /bin/true /usr/local/bin/fn-wake
/usr/local/bin/fn-wake        # increment knock (argv0 trick is NOT enough)
fieldnotes-ebpf stat
bpftool prog show
ls /sys/fs/bpf/fieldnotes
```

Reboot: systemd loads again. `systemctl disable --now fieldnotes-ebpf.service` + `fieldnotes-ebpf unload` tears it down.

## What this is *not*

Kernel implants that hide maps, override `capable()`, or attach XDP C2 are a different note. Publishing those as a drop-in backdoor is out of scope here.

## Legal

Own lab / written RoE only. You own compliance.
