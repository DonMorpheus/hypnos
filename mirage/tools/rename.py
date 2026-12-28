#!/usr/bin/env python3
"""Map bare mingw __imp_<Api> COFF imports to Maelstrom Coffee's __imp_<LIB>$<Api>.
Skips __imp_Beacon* (resolved by Demon BeaconApi table) and any symbol already
containing '$' (e.g. KERNEL32$..., MSVCRT$... from vendor headers)."""
import subprocess
import sys

src, dst = sys.argv[1], sys.argv[2]
out = subprocess.check_output(["x86_64-w64-mingw32-nm", "-u", src], text=True)
args = []
for line in out.splitlines():
    parts = line.split()
    if not parts:
        continue
    sym = parts[-1]
    if not sym.startswith("__imp_"):
        continue
    body = sym[len("__imp_"):]
    if body.startswith("Beacon") or "$" in body:
        continue
    lib = "NTDLL" if body in ("NtQueryInformationProcess", "NtUnmapViewOfSection", "NtSetInformationWorkerFactory", "NtQuerySystemInformation") else "KERNEL32"
    args += ["--redefine-sym", f"{sym}=__imp_{lib}${body}"]
subprocess.check_call(["x86_64-w64-mingw32-objcopy", *args, src, dst])
