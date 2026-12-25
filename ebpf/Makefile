# Aegis-Guard Beta eBPF Sensor Makefile
# Requires Linux kernel >= 5.8 with BTF (/sys/kernel/btf/vmlinux), clang, llvm, bpftool.

CLANG   ?= clang
BPFTOOL ?= bpftool
ARCH    := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

OUT := aegis_sensor.bpf.o

.PHONY: all vmlinux clean

all: vmlinux $(OUT)

vmlinux:
	@if [ ! -f vmlinux.h ]; then \
		$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h; \
	fi

$(OUT): aegis_sensor.bpf.c vmlinux.h
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -I. -c $< -o $@

clean:
	rm -f $(OUT) vmlinux.h
