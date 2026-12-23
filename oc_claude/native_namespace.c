/* Linux bootstrap for the offline Claude holder. No native account access. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/keyctl.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <signal.h>
#include <string.h>
#include <stdint.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__)
#define NATIVE_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define NATIVE_ARCH AUDIT_ARCH_AARCH64
#else
#error Unsupported holder architecture
#endif

#define DENY_CALL(call) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##call, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)

static int restrict_descendants(void)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        DENY_CALL(clone),
        DENY_CALL(clone3),
#ifdef SYS_fork
        DENY_CALL(fork),
#endif
#ifdef SYS_vfork
        DENY_CALL(vfork),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof(filter) / sizeof(filter[0]), .filter = filter };
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}

static int restrict_holder(int detached_cleanup)
{
    const uint32_t namespaces = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID |
        CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP;
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NATIVE_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#if defined(__x86_64__)
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
        DENY_CALL(socket),
        DENY_CALL(socketpair),
        DENY_CALL(unshare),
        DENY_CALL(setns),
        DENY_CALL(memfd_create),
        DENY_CALL(execveat),
        DENY_CALL(io_uring_setup),
        DENY_CALL(keyctl),
        DENY_CALL(add_key),
        DENY_CALL(request_key),
        /* Only the deliberate detached fixture reaches the legacy clone path. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, namespaces, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof(filter) / sizeof(filter[0]), .filter = filter };
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) ||
        (!detached_cleanup && restrict_descendants());
}

static int release(int fd)
{
    char token;
    return read(fd, &token, 1) == 1 && token == '1';
}

static int bind_file(const char *source, const char *target, unsigned long flags)
{
    int target_fd = open(target, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (target_fd < 0)
        return -1;
    return close(target_fd) || mount(source, target, NULL, MS_BIND, NULL) ||
        mount(NULL, target, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | flags, NULL);
}

static int private_root(const char *root, const char *binary, const char *profile)
{
    return mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) ||
        mount("tmpfs", root, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=1m,mode=0700") ||
        chdir(root) ||
        bind_file(binary, "native", 0) || bind_file(profile, "profile", MS_NOEXEC) ||
        mkdir("old", 0700) || mkdir("state", 0700) || mkdir("tmp", 0700) ||
        syscall(SYS_pivot_root, ".", "old") || chdir("/") ||
        umount2("/old", MNT_DETACH) || rmdir("/old") || chdir("/state");
}

static int drop_caps(void)
{
    for (int capability = 0; ; ++capability) {
        if (prctl(PR_CAPBSET_READ, capability, 0, 0, 0) < 0) {
            if (errno != EINVAL)
                return -1;
            break;
        }
        if (prctl(PR_CAPBSET_DROP, capability, 0, 0, 0))
            return -1;
    }
    struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct data[2] = {0};
    return syscall(SYS_capset, &header, data);
}

static int setup_stdio(const int *pipes)
{
    for (int target = 0; target < 3; ++target) {
        if (dup2(pipes[target], target) < 0)
            return -1;
    }
    return 0;
}

/* Exposed only to the trusted test custodian. FDs in the argument vector are
 * distinct and above stdio. No Python is run on the child side of clone3. */
int fixture_clone(int cgroup, int *pidfd, const char *root, const int *fds,
                  const char *binary, const char *profile, const char *scenario)
{
    /* Keep a bounded, writable argv entry without modifying the caller's input. */
    char scenario_arg[32];
    size_t scenario_len = strnlen(scenario, sizeof(scenario_arg));
    if (scenario_len == sizeof(scenario_arg)) {
        errno = EINVAL;
        return -1;
    }
    memcpy(scenario_arg, scenario, scenario_len + 1);

    struct clone_args args = {
        .flags = CLONE_INTO_CGROUP | CLONE_PIDFD | CLONE_NEWUSER | CLONE_NEWNS |
                 CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWCGROUP,
        .pidfd = (uintptr_t)pidfd,
        .exit_signal = SIGCHLD,
        .cgroup = cgroup,
    };
    int pid = syscall(SYS_clone3, &args, sizeof(args));
    if (pid != 0)
        return pid;
    if (!release(fds[3]))
        _exit(125);
    if (private_root(root, binary, profile) || setup_stdio(fds) ||
        dup3(fds[4], 3, O_CLOEXEC) < 0 || syscall(SYS_close_range, 4, ~0U, 0) ||
        drop_caps() || restrict_holder(strcmp(scenario_arg, "detached") == 0) ||
        setrlimit(RLIMIT_CORE, &(const struct rlimit){0, 0}) ||
        prctl(PR_SET_DUMPABLE, 1, 0, 0, 0))
        _exit(125);
    if (!release(3) || close(3))
        _exit(125);
    char *const argv[] = { "native", scenario_arg, NULL };
    char *const env[] = {
        "HOME=/state", "XDG_CONFIG_HOME=/state", "XDG_CACHE_HOME=/state",
        "XDG_DATA_HOME=/state", "XDG_STATE_HOME=/state", "TMPDIR=/tmp",
        "CLAUDE_CONFIG_DIR=/state", "LANG=C.UTF-8", NULL
    };
    execve("/native", argv, env);
    _exit(125);
}

/* Create a private anonymous session ring for synthetic qualification only. */
int fixture_seed_keyring(void)
{
    const char description[] = "oc-claude-offline-session-probe";
    const char sentinel[] = "synthetic-keyring-only";
    char observed[sizeof(sentinel)];
    if (syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, NULL) <= 0)
        return -1;
    long key = syscall(SYS_add_key, "user", description, sentinel,
                       sizeof(sentinel), KEY_SPEC_SESSION_KEYRING);
    if (key > 0 &&
        syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_SESSION_KEYRING, "user", description, 0) == key &&
        syscall(SYS_keyctl, KEYCTL_READ, key, observed, sizeof(observed)) == (long)sizeof(observed) &&
        memcmp(sentinel, observed, sizeof(observed)) == 0)
        return 0;
    syscall(SYS_keyctl, KEYCTL_REVOKE, KEY_SPEC_SESSION_KEYRING);
    return -1;
}

int fixture_clear_keyring(void)
{
    return syscall(SYS_keyctl, KEYCTL_REVOKE, KEY_SPEC_SESSION_KEYRING);
}
