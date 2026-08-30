CLANG ?= clang
CC ?= gcc
BPFTOOL ?= bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

all: fieldnotes-ebpf persist.bpf.o

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

persist.bpf.o: persist.bpf.c vmlinux.h
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) \
		-c persist.bpf.c -o $@

persist.skel.h: persist.bpf.o
	$(BPFTOOL) gen skeleton persist.bpf.o > $@

fieldnotes-ebpf: loader.c persist.skel.h
	$(CC) -O2 -Wall -o $@ loader.c -lbpf

clean:
	rm -f persist.bpf.o persist.skel.h fieldnotes-ebpf vmlinux.h

.PHONY: all clean
