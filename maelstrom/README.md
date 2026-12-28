# Maelstrom-related loaders

## `early_bird_winhttp_loader.c` — Early Bird (APC)

Flow:

1. `CreateProcessW` + **`CREATE_SUSPENDED`** (e.g. `svchost.exe`)
2. WinHTTP download + XOR decrypt (local buffer)
3. `VirtualAllocEx` / `WriteProcessMemory` into the **suspended** child
4. **`QueueUserAPC(shellcode, primary_thread, 0)`** then **`ResumeThread`**

That is **Early Bird** injection (APC before the thread’s normal start), **not** `CreateRemoteThread` (what the older `ani_loader` revision used).

Set `SERVER`, `PORT`, `PATH`, `XOR_KEY` before build. Copy into private **`Maelstrom-modules`** for real hostnames.