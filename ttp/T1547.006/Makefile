CLANG ?= clang
CC ?= gcc
BPFTOOL ?= bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

all: systemd-cgroups systemd-cgroups-helper

v1: fieldnotes-ebpf persist.bpf.o

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

persist.bpf.o: persist.bpf.c vmlinux.h
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) \
		-c persist.bpf.c -o $@

persist.skel.h: persist.bpf.o
	$(BPFTOOL) gen skeleton persist.bpf.o > $@

fieldnotes-ebpf: loader.c persist.skel.h
	$(CC) -O2 -Wall -o $@ loader.c -lbpf

implant.bpf.o: implant.bpf.c vmlinux.h
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) \
		-c implant.bpf.c -o $@

implant.skel.h: implant.bpf.o
	$(BPFTOOL) gen skeleton implant.bpf.o > $@

systemd-cgroups: agent.c implant.skel.h event.h
	$(CC) -O2 -Wall -o $@ agent.c -lbpf

systemd-cgroups-helper: helper.c
	$(CC) -O2 -Wall -o $@ helper.c

clean:
	rm -f persist.bpf.o persist.skel.h fieldnotes-ebpf vmlinux.h \
		implant.bpf.o implant.skel.h systemd-cgroups systemd-cgroups-helper

.PHONY: all v1 clean
