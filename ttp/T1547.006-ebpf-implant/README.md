# T1547.006 — eBPF persist / implant (lab)

Two layers on one Linux host. **Authorized lab only.**

| Layer | Code | Field note |
|-------|------|------------|
| **v1 counter** | `persist.bpf.c` + `loader.c` | fieldnotes `ebpf.md` |
| **v2 implant (A+B)** | `implant.bpf.c` + `agent.c` + `helper.c` | fieldnotes `ebpf-implant.md` |

v3 (current): knock stays **in the agent** — no helper `execve`, no stamp file, no journal knock. Process image is `memfd_create` + `fexecve` (`/proc/PID/exe` = `/memfd:sd-cg (deleted)`, `comm=systemd`). Disk ELF remains only so systemd can start after reboot. LSM/`fn-wake` unchanged. PID still visible — not Singularity.

## Build (v2)

```bash
make
sudo install -m0755 systemd-cgroups /usr/lib/systemd/systemd-cgroups
sudo install -m0644 systemd-cgroups.service /etc/systemd/system/systemd-cgroups.service
sudo install -m0755 /bin/true /usr/local/bin/fn-wake
sudo systemctl daemon-reload
sudo systemctl enable --now systemd-cgroups.service
```

## Operator (v2)

```text
/usr/lib/systemd/systemd-cgroups stat     # exec knock hunter deny
/usr/local/bin/fn-wake                    # knock++ in map; no child, no stamp
/usr/lib/systemd/systemd-cgroups deny-on  # optional: bpftool → EPERM
ls /sys/fs/bpf/systemd/se-cgroup
bpftool prog show   # sd_cg_rel, sd_bprm among sd_fw_*
```

Tear down: `systemctl disable --now systemd-cgroups.service`; `systemd-cgroups unload`.

`make v1` still builds the old counter (`/usr/local/sbin/fieldnotes-ebpf`).

## What this is *not*

Singularity-class hide (`kill -59`, getdents, Falco-blind). That is T1014, separate note. Do not commit C2 callbacks.

## Legal

Own lab / written RoE only. You own compliance.
