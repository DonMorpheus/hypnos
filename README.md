# hypnos

Authorized lab notes for **in-process execution** on systems you own. Named after waiting threads — the process is already asleep.

**Author:** [DonMorpheus](https://github.com/DonMorpheus)

Not a dropper kit. No live C2 endpoints or keys in this tree.

## Techniques

- `maelstrom/early_bird_winhttp_loader.c` — Early Bird APC (QueueUserAPC + ResumeThread)
- [`mirage/`](mirage/README.md) (**Mirage** BOF kit) — fileless x64 RunPE BOF with stdout/stderr pipe capture (`cascade` Early Cascade, `apc`, `thread`) and `--exfil` direct-to-loot file capture (IAT proxy for `CreateFileA/W` + CRT, zero target disk writes), shellcode injector BOF (WTH, PoolParty variants 1–8, Process Parameter Poisoning via `ShellInfo` + pipe stage, Early Cascade, APC, remote thread) and `--block-dll` mitigation policy flag. C sources, Maelstrom `mirage.py`, Cobalt Strike `mirage.cna` and standalone arg packer; `make` builds `.o` into `dist/`. Prebuilt `.o` files (not tracked on `main`): [Releases / objects](https://github.com/DonMorpheus/hypnos/releases/tag/objects) (`mirage_dist.zip` or single `.o`, with `SHA256SUMS`).
- `ttp/T1546.015-com-treatas/` — COM TreatAs (inproc + factory)
- `ttp/T1546.015-com-clickonce/` — COM ClickOnce orphan CLSID + LocalServer32
- `ttp/T1547.006-ebpf-implant/` — Linux eBPF persist + implant
- Waiting Thread Hijacking (WTH) — quieter thread hijack against threads that already wait. [Check Point / hasherezade, Apr 2025](https://research.checkpoint.com/2025/waiting-thread-hijacking/)
- Process Parameter Poisoning — payload via RTL_USER_PROCESS_PARAMETERS at process start. SensePost Jul 2026; [Flashpoint, Sep 2026](https://flashpoint.io/blog/process-parameter-poisoning-edr-evasion-technique/)
- PoolParty — Windows thread-pool execution (public research)

WTH, PoolParty (variants 1–8), Process Parameter Poisoning and RunPE BOFs are in [`mirage/`](mirage/README.md).

Configure SERVER, PORT, PATH, and XOR_KEY locally before building. Nothing live is committed.

## Legal

Pentest labs, CTF, and environments you own or have written permission to test.
