#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define DENY_SYSCALL(nr) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))

#define DENY_SYSCALL_ENOSYS(nr) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA))

#ifndef __X32_SYSCALL_BIT
#define __X32_SYSCALL_BIT 0x40000000U
#endif

static const unsigned int ALL_NEW_NS =
    CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS |
    CLONE_NEWIPC | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWTIME;

static int install_filter(int allow_userns) {
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, __X32_SYSCALL_BIT, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, ALL_NEW_NS, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        DENY_SYSCALL(__NR_unshare),
        DENY_SYSCALL(__NR_setns),
        DENY_SYSCALL(__NR_mount),
        DENY_SYSCALL(__NR_umount2),
        DENY_SYSCALL(__NR_pivot_root),
        DENY_SYSCALL(__NR_chroot),
#ifdef __NR_open_tree
        DENY_SYSCALL(__NR_open_tree),
#endif
#ifdef __NR_move_mount
        DENY_SYSCALL(__NR_move_mount),
#endif
#ifdef __NR_fsopen
        DENY_SYSCALL(__NR_fsopen),
#endif
#ifdef __NR_fsconfig
        DENY_SYSCALL(__NR_fsconfig),
#endif
#ifdef __NR_fsmount
        DENY_SYSCALL(__NR_fsmount),
#endif
#ifdef __NR_fspick
        DENY_SYSCALL(__NR_fspick),
#endif
#ifdef __NR_mount_setattr
        DENY_SYSCALL(__NR_mount_setattr),
#endif
#ifdef __NR_clone3
        DENY_SYSCALL_ENOSYS(__NR_clone3),
#endif
        DENY_SYSCALL(__NR_bpf),
        DENY_SYSCALL(__NR_ptrace),
        DENY_SYSCALL(__NR_process_vm_readv),
        DENY_SYSCALL(__NR_process_vm_writev),
        DENY_SYSCALL(__NR_kexec_load),
#ifdef __NR_kexec_file_load
        DENY_SYSCALL(__NR_kexec_file_load),
#endif
        DENY_SYSCALL(__NR_init_module),
        DENY_SYSCALL(__NR_finit_module),
        DENY_SYSCALL(__NR_delete_module),
        DENY_SYSCALL(__NR_reboot),
        DENY_SYSCALL(__NR_swapon),
        DENY_SYSCALL(__NR_swapoff),
        DENY_SYSCALL(__NR_acct),
        DENY_SYSCALL(__NR_quotactl),
        DENY_SYSCALL(__NR_add_key),
        DENY_SYSCALL(__NR_keyctl),
#ifdef __NR_perf_event_open
        DENY_SYSCALL(__NR_perf_event_open),
#endif
#ifdef __NR_userfaultfd
        DENY_SYSCALL(__NR_userfaultfd),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    const size_t count = sizeof(filter) / sizeof(filter[0]);

    if (allow_userns) {
        for (size_t i = 0; i < count; i++) {
            if (filter[i].code == (BPF_JMP | BPF_JSET | BPF_K) && filter[i].k == ALL_NEW_NS) {
                filter[i].k = ALL_NEW_NS & ~((unsigned int)CLONE_NEWUSER);
                break;
            }
        }
    }

    struct sock_fprog prog = {
        .len = (unsigned short)count,
        .filter = filter,
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        perror("seccomp-exec: PR_SET_NO_NEW_PRIVS");
        return -1;
    }
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) != 0) {
        perror("seccomp-exec: PR_SET_SECCOMP");
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    int allow_userns = 0;
    int argi = 1;
    if (argc > 2 && strcmp(argv[1], "--allow-userns") == 0) {
        allow_userns = 1;
        argi = 2;
    }
    if (argi >= argc) {
        fprintf(stderr, "usage: seccomp-exec [--allow-userns] <program> [args...]\n");
        return 64;
    }
    if (install_filter(allow_userns) != 0) {
        return 78;
    }
    execvp(argv[argi], &argv[argi]);
    perror("seccomp-exec: execvp");
    return 71;
}
