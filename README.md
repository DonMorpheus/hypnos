# loaders

Windows loader / staging snippets for **authorized lab work** (e.g. [Havoc](https://github.com/HavocFramework/Havoc) modules, home AD lab).

**Author:** [DonMorpheus](https://github.com/DonMorpheus)

## Contents

| Path | Description |
|------|-------------|
| [`havoc/early_bird_winhttp_loader.c`](havoc/early_bird_winhttp_loader.c) | WinHTTP fetch, XOR, **Early Bird** APC inject (`QueueUserAPC` + `ResumeThread`) |
| [`ttp/T1546.015/`](ttp/T1546.015/) | COM hijack via **TreatAs** (inproc + factory, not `DllMain` / `%Temp%`) |
| [`ttp/T1547.006/`](ttp/T1547.006/) | Linux **eBPF persist + implant** (ringbuf exec, LSM vs bpftool, systemd camouflage) |

Configure `SERVER`, `PORT`, `PATH`, and `XOR_KEY` before building. **No live C2 endpoints or keys are committed** — set your own in a private fork or local copy.

## Build (example)

MinGW-w64 on Linux or MSVC on Windows; link `winhttp.lib`. Exact flags depend on your toolchain and Havoc module layout.

## Legal

For **pentest labs, CTF, and environments you own or have written permission to test** only. You are responsible for compliance with local law and engagement rules.

## License

[MIT](LICENSE)