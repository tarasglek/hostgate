# Build everything into build/ (static, no libbpf in hostgate-load-list / hostgate-canary). hostgate-attach is the PoC loader (libbpf).
CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra
B = build
all: $(B)/hostgate-load-list $(B)/hostgate-ctl $(B)/hostgate-canary $(B)/hostgate.bpf.o $(B)/hostgate-attach $(B)/hostgate-log
$(B):; mkdir -p $(B)
$(B)/hostgate-load-list: hostgate-load-list.c | $(B); $(CC) $(CFLAGS) -static -o $@ $<
$(B)/hostgate-canary: hostgate-canary.c | $(B); $(CC) $(CFLAGS) -static -o $@ $<
$(B)/hostgate-ctl: hostgate-ctl.c hostgate-verdicts.h | $(B); $(CC) $(CFLAGS) -static -o $@ $<
$(B)/hostgate.bpf.o: hostgate.bpf.c | $(B); clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c $< -o $@
$(B)/hostgate-attach: hostgate-attach.c eustub.c hostgate-verdicts.h | $(B); $(CC) -O2 -static -o $@ hostgate-attach.c eustub.c -lbpf -lelf -lz -lzstd
$(B)/hostgate-log: hostgate-log.c eustub.c hostgate-verdicts.h | $(B); $(CC) -O2 -static -o $@ hostgate-log.c eustub.c -lbpf -lelf -lz -lzstd
clean:; rm -rf $(B)
