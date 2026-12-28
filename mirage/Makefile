# Mirage — fileless x64 RunPE + shellcode injection BOFs (mingw-w64 x64 + python3 required)
CC64      := x86_64-w64-mingw32-gcc
OBJCOPY64 := x86_64-w64-mingw32-objcopy
LD64      := x86_64-w64-mingw32-ld
STRIP64   := x86_64-w64-mingw32-strip
CFLAGS    := -c -Os -fno-stack-protector -fno-ident -fno-asynchronous-unwind-tables -Wno-int-conversion -Wno-unused-function
POOL_OBJS := dist/pool_v1.x64.o dist/pool_v2.x64.o dist/pool_v3.x64.o dist/pool_v4.x64.o dist/pool_v5.x64.o dist/pool_v6.x64.o dist/pool_v7.x64.o dist/pool_v8.x64.o
OBJS      := dist/runpe.x64.o dist/inject.x64.o $(POOL_OBJS)

all: $(OBJS)

dist:
	mkdir -p dist

dist/runpe.x64.o: src/runpe.c src/bof_util.h src/exfil_hook.h tools/rename.py | dist
	$(CC64) $(CFLAGS) -fno-builtin -o dist/runpe.raw.o src/runpe.c
	python3 tools/rename.py dist/runpe.raw.o dist/runpe.map.o
	$(STRIP64) --strip-unneeded -o $@ dist/runpe.map.o
	rm -f dist/runpe.raw.o dist/runpe.map.o

dist/inject.x64.o: src/inject.c src/bof_util.h tools/rename.py | dist
	$(CC64) $(CFLAGS) -o dist/inject.raw.o src/inject.c
	python3 tools/rename.py dist/inject.raw.o dist/inject.map.o
	$(STRIP64) --strip-unneeded -o $@ dist/inject.map.o
	rm -f dist/inject.raw.o dist/inject.map.o

dist/pool_v%.x64.o: src/pool_dispatch.c pool/src/Variant_%.c pool/PoolPartyBof.h pool/beacon.h tools/rename.py tools/fold_pool_relocs.py | dist
	$(CC64) -DPP_ENTRY=pp_go_v$* -DPP_VARIANT=$* $(CFLAGS) -o dist/pd_$*.raw.o src/pool_dispatch.c
	python3 tools/rename.py dist/pd_$*.raw.o dist/pd_$*.map.o
	$(CC64) $(CFLAGS) -Ipool -o dist/pp_$*.raw.o pool/src/Variant_$*.c
	python3 tools/rename.py dist/pp_$*.raw.o dist/pp_$*.map.o
	$(OBJCOPY64) --redefine-sym go=pp_go_v$* dist/pp_$*.map.o dist/pp_$*.o
	$(LD64) -r dist/pd_$*.map.o dist/pp_$*.o -o dist/comb_$*.o
	python3 tools/fold_pool_relocs.py dist/comb_$*.o dist/fold_$*.o
	$(STRIP64) --strip-unneeded -o $@ dist/fold_$*.o
	rm -f dist/pd_$*.raw.o dist/pd_$*.map.o dist/pp_$*.raw.o dist/pp_$*.map.o dist/pp_$*.o dist/comb_$*.o dist/fold_$*.o

clean:
	rm -f dist/*.o

.PHONY: all clean
