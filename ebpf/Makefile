BPF_CLANG=clang
BPF_CFLAGS=-O2 -g -Wall -target bpf

all:
	$(BPF_CLANG) $(BPF_CFLAGS) -c xdp_ddos.c -o xdp_ddos.o
