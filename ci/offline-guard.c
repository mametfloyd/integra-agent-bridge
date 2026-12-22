/* Fixed Linux x86-64 lab entry. Add restrictions to the existing Docker policy. */
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#if !defined(__x86_64__) || defined(__ILP32__)
#error The offline runner requires native Linux x86-64
#endif

#define REJECT(name) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, SYS_##name, 0, 1), \
                     BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ERRNO | EPERM)

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    char *end = NULL;
    long port = strtol(argv[1], &end, 10);
    if (*end || port < 1024 || port > 65535) return 2;
    struct sock_filter rules[] = {
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP|BPF_JGE|BPF_K, 0x40000000U, 0, 1),
        BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_KILL_PROCESS),
        REJECT(socket), REJECT(socketpair), REJECT(connect), REJECT(bind),
        REJECT(listen), REJECT(accept), REJECT(accept4), REJECT(sendto),
        REJECT(sendmsg), REJECT(sendmmsg), REJECT(io_uring_setup),
        REJECT(io_uring_enter), REJECT(io_uring_register),
        BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ALLOW)
    };
    struct sock_fprog prog = { .len = sizeof(rules)/sizeof(rules[0]), .filter = rules };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0)) return 3;
    execl("/node", "/node", "/lab/probe.cjs", "child", argv[1], (char *)NULL);
    return 4;
}
