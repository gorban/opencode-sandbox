/* Native held setup for the disposable ordinary-discovery rehearsal. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#if !defined(__x86_64__)
#error The rehearsal bootstrap is pinned to x86-64 Linux
#endif

#define SETUP_REFUSED 125
#define GATE_FD 3
#define READY_FD 4
#define ROOT_FD 5
#define CLIENT_TREE_FD 6
#define NULL_FD 7
#define SAFE_FLAGS (MS_NOSUID | MS_NODEV)

static int isolate_descriptors(const int fds[5])
{
    int copies[5];
    for (size_t i = 0; i < 5; ++i) {
        copies[i] = fcntl(fds[i], F_DUPFD_CLOEXEC, 20);
        if (copies[i] < 0)
            return -1;
    }
    for (size_t i = 0; i < 5; ++i)
        if (dup3(copies[i], GATE_FD + (int)i, O_CLOEXEC) < 0)
            return -1;
    for (int target = 0; target < GATE_FD; ++target)
        if (dup2(NULL_FD, target) < 0)
            return -1;
    return syscall(SYS_close_range, NULL_FD, ~0U, 0) == 0 ? 0 : -1;
}

static int held(char observation, char permit)
{
    char release;
    return write(READY_FD, &observation, 1) != 1 ||
        read(GATE_FD, &release, 1) != 1 || release != permit;
}

static int bind_read_only(const char *source, const char *target, unsigned long flags)
{
    return mount(source, target, NULL, MS_BIND, NULL) ||
        mount(NULL, target, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | flags, NULL);
}

static int require_source(int descriptor, const char *path, mode_t type)
{
    struct stat pinned;
    struct stat visible;
    if (fstat(descriptor, &pinned) || fstatat(AT_FDCWD, path, &visible, AT_SYMLINK_NOFOLLOW) ||
        pinned.st_dev != visible.st_dev || pinned.st_ino != visible.st_ino ||
        (visible.st_mode & S_IFMT) != type)
        return -1;
    return 0;
}

static int prepare_root(void)
{
    /* Reopen the staging path in this mount namespace. The inherited
     * descriptor supplies the identity, not the bind source's mount. */
    char location[PATH_MAX];
    ssize_t length = readlink("/proc/self/fd/5", location, sizeof(location) - 1);
    if (length < 1 || (size_t)length >= sizeof(location) - 1 || location[0] != '/')
        return -1;
    location[length] = '\0';
    char *leaf = strrchr(location, '/');
    if (leaf == location || strcmp(leaf, "/root"))
        return -1;
    *leaf = '\0';
    if (chdir(location) || require_source(ROOT_FD, "root", S_IFDIR))
        return -1;

    return mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) ||
        bind_read_only("root", "root", SAFE_FLAGS) || chdir("root") ||
        require_source(STDIN_FILENO, "/dev/null", S_IFCHR) ||
        bind_read_only("/dev/null", "dev/null", MS_NOSUID | MS_NOEXEC) ||
        mount("tmpfs", "tmp", "tmpfs", SAFE_FLAGS | MS_NOEXEC, "mode=0700,size=8m") ||
        mount("tmpfs", "work", "tmpfs", SAFE_FLAGS | MS_NOEXEC, "mode=0700,size=1m") ||
        mount("proc", "proc", "proc", MS_RDONLY | SAFE_FLAGS | MS_NOEXEC, NULL) ||
        /* The working directory is inside the new bind mount. Detach the inherited root. */
        syscall(SYS_pivot_root, ".", ".") || umount2(".", MNT_DETACH) || chdir("/") ||
        close(ROOT_FD);
}

static int install_client(void)
{
    const char *source = "/fixture/client-source";
    return require_source(CLIENT_TREE_FD, source, S_IFDIR) ||
        bind_read_only(source, "/usr/libexec", SAFE_FLAGS) || close(CLIENT_TREE_FD);
}

static int drop_capabilities(void)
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
    struct __user_cap_data_struct none[2] = {0};
    return syscall(SYS_capset, &header, none) == 0 ? 0 : -1;
}

static int restrict_namespaces(void)
{
    const uint32_t new_namespace = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID |
        CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP;
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_unshare, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setns, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, new_namespace, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof(filter) / sizeof(filter[0]), .filter = filter };
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}

/* Call from a single-threaded dedicated outside owner. fds are the read gate,
 * readiness writer, staged root directory, staged libexec directory and null. */
int ordinary_fixture_clone(int *pidfd, const int fds[5])
{
    if (!pidfd || !fds) {
        errno = EINVAL;
        return -1;
    }
    struct clone_args args = {
        .flags = CLONE_PIDFD | CLONE_NEWUSER | CLONE_NEWNS |
                 CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWIPC,
        .pidfd = (uintptr_t)pidfd,
        .exit_signal = SIGCHLD,
    };
    int pid = (int)syscall(SYS_clone3, &args, sizeof(args));
    if (pid != 0)
        return pid;

    if (isolate_descriptors(fds) || prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) ||
        held('H', 'R') || prepare_root() || held('P', 'M') || install_client() ||
        drop_capabilities() || restrict_namespaces() ||
        setrlimit(RLIMIT_CORE, &(const struct rlimit){0, 0}) ||
        write(READY_FD, "C", 1) != 1 || close(READY_FD) || fcntl(GATE_FD, F_SETFD, 0))
        _exit(SETUP_REFUSED);

    char *const argv[] = {
        "/usr/bin/python3", "-ISB",
        "/fixture/source/docs/prds/spikes/i4f/ordinary-dual-provider/entry-discovery/fixture_pid1.py",
        NULL,
    };
    char *const env[] = { "HOME=/work", "TMPDIR=/tmp", "LANG=C", NULL };
    execve(argv[0], argv, env);
    _exit(SETUP_REFUSED);
}
