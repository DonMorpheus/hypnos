#!/usr/bin/env python3
"""Fold defined-symbol COFF relocations to section symbols (offset into addend)
and build a compact symbol table with only: `go`, section symbols and __imp_ imports.
Produces a clean Coffee-compatible .o with zero named non-import internal symbols."""
import struct
import sys

src, dst = sys.argv[1], sys.argv[2]
d = bytearray(open(src, 'rb').read())
nsec = struct.unpack_from('<H', d, 2)[0]
szopt = struct.unpack_from('<H', d, 16)[0]
psym, nsym = struct.unpack_from('<I', d, 8)[0], struct.unpack_from('<I', d, 12)[0]
strtab_off = psym + nsym * 18
# string table length from its 4-byte header
strtab_size = struct.unpack_from('<I', d, strtab_off)[0]
strtab_bytes = bytes(d[strtab_off:strtab_off + strtab_size])

sym_at = {}
sec_sym_idx = {}
go_idx = None
records = []  # list of (index_in_table, raw18, aux_count)
i = 0
while i < nsym:
    off = psym + i * 18
    raw18 = bytes(d[off:off + 18])
    v0, v1 = struct.unpack('<II', raw18[:8])
    if v0 == 0:
        p = strtab_off + v1
        endp = d.index(b'\0', p)
        name = bytes(d[p:endp]).decode(errors='replace')
    else:
        name = raw18[:8].split(b'\0')[0].decode(errors='replace')
    val = struct.unpack_from('<I', raw18, 8)[0]
    sec = struct.unpack('<h', raw18[12:14])[0]
    scls = raw18[16]
    aux = raw18[17]
    sym_at[i] = (sec, val, name)
    if sec > 0 and scls == 3 and name.startswith('.') and sec not in sec_sym_idx:
        sec_sym_idx[sec] = i
    if sec > 0 and name == 'go':
        go_idx = i
    records.append((i, raw18, aux))
    i += 1 + aux

# 1. Retarget all defined-symbol relocs to their section symbol and fold Symbol.Value into addend
relocs_patches = []  # (roff_sidx_pos, old_target_sym_index) after retarget
for si in range(nsec):
    s_off = 20 + szopt + 40 * si
    raw_ptr = struct.unpack_from('<I', d, s_off + 20)[0]
    rel_ptr = struct.unpack_from('<I', d, s_off + 24)[0]
    nrel = struct.unpack_from('<H', d, s_off + 32)[0]
    if not rel_ptr or not nrel:
        continue
    for r in range(nrel):
        roff = rel_ptr + r * 10
        va = struct.unpack_from('<I', d, roff)[0]
        sidx = struct.unpack_from('<I', d, roff + 4)[0]
        rtype = struct.unpack_from('<H', d, roff + 8)[0]
        if sidx not in sym_at:
            continue
        tsec, val, _ = sym_at[sidx]
        if tsec <= 0 or sidx == sec_sym_idx.get(tsec):
            relocs_patches.append((roff + 4, sidx))
            continue
        target_sec_idx = sec_sym_idx.get(tsec)
        if not target_sec_idx:
            relocs_patches.append((roff + 4, sidx))
            continue
        aoff = raw_ptr + va
        if rtype == 0x0001:  # ADDR64
            add = struct.unpack_from('<q', d, aoff)[0]
            struct.pack_into('<q', d, aoff, add + val)
        else:
            add = struct.unpack_from('<i', d, aoff)[0]
            struct.pack_into('<i', d, aoff, add + val)
        relocs_patches.append((roff + 4, target_sec_idx))

# 2. Keep only: go, section symbols, undefined symbols (imports). Build compacted table.
keep = set(sec_sym_idx.values())
for idx, (sec, _, name) in sym_at.items():
    if sec == 0:
        keep.add(idx)
if go_idx is not None:
    keep.add(go_idx)
keep_list = sorted(keep)

old_to_new = {}
new_sym_bytes = bytearray()
new_idx = 0
rec_by_idx = {r[0]: (r[1], r[2]) for r in records}
for k in keep_list:
    raw18, aux = rec_by_idx[k]
    old_to_new[k] = new_idx
    new_sym_bytes += raw18
    # copy aux raw bytes from source table
    aux_start = psym + (k + 1) * 18
    new_sym_bytes += d[aux_start:aux_start + aux * 18]
    for a in range(aux):
        old_to_new[k + 1 + a] = new_idx + 1 + a
    new_idx += 1 + aux

# 3. Apply new symbol indices to relocations
for pos, old_idx in relocs_patches:
    struct.pack_into('<I', d, pos, old_to_new[old_idx])

# 4. Write compacted symbol table + string table at psym, update header NumberOfSymbols
end_needed = psym + len(new_sym_bytes) + len(strtab_bytes)
if len(d) < end_needed:
    d.extend(b'\x00' * (end_needed - len(d)))
d[psym:psym + len(new_sym_bytes)] = new_sym_bytes
st_new = psym + len(new_sym_bytes)
d[st_new:st_new + len(strtab_bytes)] = strtab_bytes
# zero leftover trailing bytes from old table/string table so nothing stale confuses parsers
tail_end = max(psym + nsym * 18 + strtab_size, st_new + len(strtab_bytes))
if tail_end > st_new + len(strtab_bytes):
    d[st_new + len(strtab_bytes):tail_end] = b'\x00' * (tail_end - (st_new + len(strtab_bytes)))
struct.pack_into('<I', d, 12, new_idx)

open(dst, 'wb').write(d)
