/* Exact-source coverage model. Effectful calls are intercepted on the measured object only. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/keyctl.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

int fixture_clone(int, int *, const char *, const int *, const char *, const char *, const char *);
int fixture_seed_keyring(void);
int fixture_clear_keyring(void);

enum call {
    CLONE, READ_BARRIER, MOUNT_PRIVATE, MOUNT_ROOT, CHDIR_ROOT, OPEN_FILE,
    CLOSE_FILE, MOUNT_BIND, REMOUNT, MKDIR_ONE, PIVOT, CHDIR_SLASH,
    UMOUNT_OLD, REMOVE_OLD, CHDIR_STATE, DUP_TO_STDIO, DUP_ACK,
    CLOSE_RANGE, CAP_READ_ZERO, CAP_DROP, CAP_READ_END, CAP_SET,
    NO_NEW_PRIVS, SECCOMP, SET_LIMIT, DUMPABLE, READ_ACK, CLOSE_ACK,
    EXEC, KEY_JOIN, KEY_ADD, KEY_SEARCH, KEY_READ, KEY_REVOKE,
};

enum fault { NO_FAULT, ERROR, WRONG_DATA };

static const enum call *queue;
static size_t length, next, fail_at;
static enum fault fault;
static sigjmp_buf stop;
static int parent_result;
static int *expected_pidfd;
static const char *expected_scenario;

static const enum call normal[] = {
    CLONE, READ_BARRIER, MOUNT_PRIVATE, MOUNT_ROOT, CHDIR_ROOT,
    OPEN_FILE, CLOSE_FILE, MOUNT_BIND, REMOUNT, OPEN_FILE, CLOSE_FILE, MOUNT_BIND, REMOUNT,
    MKDIR_ONE, MKDIR_ONE, MKDIR_ONE, PIVOT, CHDIR_SLASH, UMOUNT_OLD, REMOVE_OLD, CHDIR_STATE,
    DUP_TO_STDIO, DUP_TO_STDIO, DUP_TO_STDIO, DUP_ACK, CLOSE_RANGE,
    CAP_READ_ZERO, CAP_DROP, CAP_READ_END, CAP_SET, NO_NEW_PRIVS, SECCOMP, SECCOMP,
    SET_LIMIT, DUMPABLE, READ_ACK, CLOSE_ACK, EXEC,
};
#define ITEMS(a) (sizeof(a) / sizeof((a)[0]))
static const int fds[] = { 10, 11, 12, 13, 14 };

static void reset(const enum call *steps, size_t count, size_t failed, enum fault error)
{
    queue = steps;
    length = count;
    next = 0;
    fail_at = failed;
    fault = error;
    parent_result = 0;
}

static enum fault hit(enum call step)
{
    assert(next < length && queue[next] == step);
    return next++ == fail_at ? fault : NO_FAULT;
}

static int status(enum call step)
{
    if (hit(step) == ERROR) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

long oc_model_syscall(long number, ...)
{
    switch (number) {
    case SYS_clone3: {
        va_list args;
        va_start(args, number);
        const struct clone_args *clone = va_arg(args, struct clone_args *);
        assert(va_arg(args, size_t) == sizeof(*clone));
        va_end(args);
        assert(clone->flags == (CLONE_INTO_CGROUP | CLONE_PIDFD | CLONE_NEWUSER |
                              CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWUTS |
                              CLONE_NEWIPC | CLONE_NEWCGROUP));
        assert(clone->pidfd == (uintptr_t)expected_pidfd && clone->cgroup == 42 &&
               clone->exit_signal == SIGCHLD);
        assert(hit(CLONE) == NO_FAULT);
        if (parent_result < 0)
            errno = ENOSYS;
        if (parent_result > 0)
            *expected_pidfd = 17;
        return parent_result;
    }
    case SYS_pivot_root: {
        va_list args;
        va_start(args, number);
        assert(!strcmp(va_arg(args, char *), "."));
        assert(!strcmp(va_arg(args, char *), "old"));
        va_end(args);
        return status(PIVOT);
    }
    case SYS_close_range: {
        va_list args;
        va_start(args, number);
        assert(va_arg(args, int) == 4);
        assert(va_arg(args, unsigned int) == ~0U);
        assert(va_arg(args, int) == 0);
        va_end(args);
        return status(CLOSE_RANGE);
    }
    case SYS_capset: {
        va_list args;
        va_start(args, number);
        const struct __user_cap_header_struct *header = va_arg(args, struct __user_cap_header_struct *);
        const struct __user_cap_data_struct *data = va_arg(args, struct __user_cap_data_struct *);
        va_end(args);
        assert(header->version == _LINUX_CAPABILITY_VERSION_3 && header->pid == 0);
        for (int i = 0; i < 2; ++i)
            assert(!data[i].effective && !data[i].permitted && !data[i].inheritable);
        return status(CAP_SET);
    }
    case SYS_add_key: {
        va_list args;
        va_start(args, number);
        assert(!strcmp(va_arg(args, char *), "user"));
        assert(!strcmp(va_arg(args, const char *), "oc-claude-offline-session-probe"));
        assert(!strcmp(va_arg(args, const char *), "synthetic-keyring-only"));
        assert(va_arg(args, size_t) == sizeof("synthetic-keyring-only"));
        assert(va_arg(args, int) == KEY_SPEC_SESSION_KEYRING);
        va_end(args);
        return status(KEY_ADD) < 0 ? -1 : 190;
    }
    case SYS_keyctl: {
        va_list args;
        va_start(args, number);
        int command = va_arg(args, int);
        int result;
        switch (command) {
        case KEYCTL_JOIN_SESSION_KEYRING:
            assert(va_arg(args, void *) == NULL);
            result = status(KEY_JOIN) < 0 ? -1 : 191;
            break;
        case KEYCTL_SEARCH:
            assert(va_arg(args, int) == KEY_SPEC_SESSION_KEYRING);
            assert(!strcmp(va_arg(args, char *), "user"));
            assert(!strcmp(va_arg(args, const char *), "oc-claude-offline-session-probe"));
            assert(va_arg(args, int) == 0);
            result = status(KEY_SEARCH) < 0 ? -1 : 190;
            break;
        case KEYCTL_READ: {
            assert(va_arg(args, long) == 190);
            char *buffer = va_arg(args, char *);
            assert(va_arg(args, size_t) == sizeof("synthetic-keyring-only"));
            enum fault response = hit(KEY_READ);
            if (response == ERROR) {
                result = -1;
            } else {
                memcpy(buffer, "synthetic-keyring-only", sizeof("synthetic-keyring-only"));
                if (response == WRONG_DATA)
                    buffer[0] = 'w';
                result = sizeof("synthetic-keyring-only");
            }
            break;
        }
        case KEYCTL_REVOKE:
            assert(va_arg(args, int) == KEY_SPEC_SESSION_KEYRING);
            result = status(KEY_REVOKE);
            break;
        default:
            assert(!"unexpected keyctl command");
            result = -1;
        }
        va_end(args);
        return result;
    }
    default:
        assert(!"unexpected syscall");
        return -1;
    }
}

int oc_model_open(const char *path, int flags, ...)
{
    assert(strcmp(path, "native") == 0 || strcmp(path, "profile") == 0);
    assert(flags == (O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC));
    va_list args;
    va_start(args, flags);
    assert(va_arg(args, int) == 0600);
    va_end(args);
    return status(OPEN_FILE) < 0 ? -1 : 100;
}

int oc_model_close(int fd)
{
    assert(fd == 3 || fd == 100);
    return status(fd == 3 ? CLOSE_ACK : CLOSE_FILE);
}

int oc_model_mount(const char *src, const char *target, const char *type, unsigned long flags, const void *data)
{
    if (flags & MS_PRIVATE) {
        assert(flags == (MS_REC | MS_PRIVATE) && !strcmp(target, "/"));
        assert(!src && !type && !data);
        return status(MOUNT_PRIVATE);
    }
    if (flags & MS_BIND) {
        int profile = !strcmp(target, "profile");
        assert(profile || !strcmp(target, "native"));
        assert(!type && !data);
        if (flags & MS_REMOUNT) {
            unsigned long required = MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV;
            assert(!src && flags == (profile ? required | MS_NOEXEC : required));
            return status(REMOUNT);
        }
        assert(flags == MS_BIND && !strcmp(src, profile ? "dummy-profile" : "dummy-binary"));
        return status(MOUNT_BIND);
    }
    assert(flags == (MS_NOSUID | MS_NODEV | MS_NOEXEC) && !strcmp(src, "tmpfs"));
    assert(!strcmp(target, "dummy-root") && !strcmp(type, "tmpfs"));
    assert(!strcmp(data, "size=1m,mode=0700"));
    return status(MOUNT_ROOT);
}

int oc_model_chdir(const char *path)
{
    if (!strcmp(path, "/")) return status(CHDIR_SLASH);
    if (!strcmp(path, "/state")) return status(CHDIR_STATE);
    assert(!strcmp(path, "dummy-root"));
    return status(CHDIR_ROOT);
}

int oc_model_mkdir(const char *path, mode_t mode)
{
    assert(mode == 0700);
    assert(!strcmp(path, "old") || !strcmp(path, "state") || !strcmp(path, "tmp"));
    return status(MKDIR_ONE);
}

int oc_model_umount2(const char *path, int mode)
{
    assert(!strcmp(path, "/old") && mode == MNT_DETACH);
    return status(UMOUNT_OLD);
}

int oc_model_rmdir(const char *path)
{
    assert(!strcmp(path, "/old"));
    return status(REMOVE_OLD);
}

int oc_model_dup2(int fd, int target)
{
    assert(target >= 0 && target < 3 && fd == fds[target]);
    return status(DUP_TO_STDIO) < 0 ? -1 : target;
}

int oc_model_dup3(int fd, int target, int flags)
{
    assert(fd == fds[4] && target == 3 && flags == O_CLOEXEC);
    return status(DUP_ACK) < 0 ? -1 : target;
}

#define BLOCK_SYSCALL(syscall_name) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##syscall_name, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)

static const struct sock_filter holder_filter[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BLOCK_SYSCALL(socket),
    BLOCK_SYSCALL(socketpair),
    BLOCK_SYSCALL(unshare),
    BLOCK_SYSCALL(setns),
    BLOCK_SYSCALL(memfd_create),
    BLOCK_SYSCALL(execveat),
    BLOCK_SYSCALL(io_uring_setup),
    BLOCK_SYSCALL(keyctl),
    BLOCK_SYSCALL(add_key),
    BLOCK_SYSCALL(request_key),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K,
             CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET |
             CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
};

static const struct sock_filter descendant_filter[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BLOCK_SYSCALL(clone),
    BLOCK_SYSCALL(clone3),
    BLOCK_SYSCALL(fork),
    BLOCK_SYSCALL(vfork),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
};

static void expect_filter(const struct sock_fprog *program,
                          const struct sock_filter *expected, size_t length)
{
    assert(program && program->filter && program->len == length);
    for (size_t i = 0; i < length; ++i) {
        const struct sock_filter *actual = program->filter + i;
        assert(actual->code == expected[i].code && actual->jt == expected[i].jt &&
               actual->jf == expected[i].jf && actual->k == expected[i].k);
    }
}

_Static_assert(ITEMS(holder_filter) == 33 && ITEMS(descendant_filter) == 10,
               "unexpected filter inventory");

int oc_model_prctl(int option, ...)
{
    switch (option) {
    case PR_CAPBSET_READ: {
        va_list args;
        va_start(args, option);
        int capability = va_arg(args, int);
        va_end(args);
        assert(capability == 0 || capability == 1);
        int result = status(capability ? CAP_READ_END : CAP_READ_ZERO);
        if (capability || result < 0) {
            errno = result < 0 ? EPERM : EINVAL;
            return -1;
        }
        return 1;
    }
    case PR_CAPBSET_DROP: {
        va_list args;
        va_start(args, option);
        assert(va_arg(args, int) == 0);
        va_end(args);
        return status(CAP_DROP);
    }
    case PR_SET_NO_NEW_PRIVS: {
        va_list args;
        va_start(args, option);
        assert(va_arg(args, int) == 1);
        for (int i = 0; i < 3; ++i)
            assert(va_arg(args, int) == 0);
        va_end(args);
        return status(NO_NEW_PRIVS);
    }
    case PR_SET_SECCOMP: {
        va_list args;
        va_start(args, option);
        assert(va_arg(args, int) == SECCOMP_MODE_FILTER);
        const struct sock_fprog *program = va_arg(args, struct sock_fprog *);
        va_end(args);
        if (next > 0 && queue[next - 1] == SECCOMP)
            expect_filter(program, descendant_filter, ITEMS(descendant_filter));
        else
            expect_filter(program, holder_filter, ITEMS(holder_filter));
        return status(SECCOMP);
    }
    case PR_SET_DUMPABLE: {
        va_list args;
        va_start(args, option);
        assert(va_arg(args, int) == 1);
        for (int i = 0; i < 3; ++i)
            assert(va_arg(args, int) == 0);
        va_end(args);
        return status(DUMPABLE);
    }
    default:
        assert(!"unexpected prctl");
        return -1;
    }
}

ssize_t oc_model_read(int fd, void *buffer, size_t size)
{
    assert(size == 1 && (fd == 3 || fd == fds[3]));
    enum fault result = hit(fd == 3 ? READ_ACK : READ_BARRIER);
    if (result == ERROR)
        return 0;
    *(char *)buffer = result == WRONG_DATA ? '0' : '1';
    return 1;
}

int oc_model_setrlimit(__rlimit_resource_t resource, const struct rlimit *limit)
{
    assert(resource == RLIMIT_CORE && limit->rlim_cur == 0 && limit->rlim_max == 0);
    return status(SET_LIMIT);
}

int oc_model_execve(const char *path, char *const argv[], char *const env[])
{
    assert(!strcmp(path, "/native") && !strcmp(argv[0], "native") && !argv[2]);
    assert(!strcmp(argv[1], expected_scenario));
    const char *expected[] = {
        "HOME=/state", "XDG_CONFIG_HOME=/state", "XDG_CACHE_HOME=/state",
        "XDG_DATA_HOME=/state", "XDG_STATE_HOME=/state", "TMPDIR=/tmp",
        "CLAUDE_CONFIG_DIR=/state", "LANG=C.UTF-8",
    };
    for (size_t i = 0; i < ITEMS(expected); ++i)
        assert(env[i] && !strcmp(env[i], expected[i]));
    assert(!env[ITEMS(expected)]);
    if (status(EXEC) < 0)
        return -1;
    siglongjmp(stop, 1);
}

_Noreturn void oc_model__exit(int code)
{
    assert(code == 125);
    siglongjmp(stop, 2);
}

static void run_child(const char *scenario, const enum call *steps, size_t count, size_t failed, enum fault error)
{
    reset(steps, count, failed, error);
    int witness = -1;
    expected_pidfd = &witness;
    expected_scenario = scenario;
    int terminal = sigsetjmp(stop, 0);
    if (!terminal) {
        fixture_clone(42, &witness, "dummy-root", fds, "dummy-binary", "dummy-profile", scenario);
        assert(!"child unexpectedly returned");
    }
    assert(terminal == (error == NO_FAULT ? 1 : 2) && next == length);
}

static void key_case(const enum call *steps, size_t count, size_t fail, enum fault error, int wanted)
{
    reset(steps, count, fail, error);
    assert(fixture_seed_keyring() == wanted && next == length);
}

int main(int argc, char **argv)
{
    assert(argc == 1 || (argc == 2 && !strcmp(argv[1], "--omit-keyring-mismatch")));
    int witness = -1;
    expected_pidfd = &witness;
    reset(normal, 0, 0, NO_FAULT);
    assert(fixture_clone(42, &witness, "dummy-root", fds, "dummy-binary", "dummy-profile",
                         "01234567890123456789012345678901") == -1 && errno == EINVAL && next == 0);
    for (int mode = -1; mode <= 1; mode += 2) {
        reset(normal, 1, 1, NO_FAULT);
        witness = -1;
        parent_result = mode;
        assert(fixture_clone(42, &witness, "dummy-root", fds, "dummy-binary", "dummy-profile",
                             "0123456789012345678901234567890") == mode && next == length);
        assert(mode < 0 ? errno == ENOSYS && witness == -1 : witness == 17);
    }
    run_child("ordinary", normal, ITEMS(normal), 0, NO_FAULT);
    enum call detached[ITEMS(normal) - 1];
    size_t out = 0;
    for (size_t i = 0; i < ITEMS(normal); ++i) {
        if (i > 0 && normal[i] == SECCOMP && normal[i - 1] == SECCOMP)
            continue;
        detached[out++] = normal[i];
    }
    assert(out == ITEMS(detached));
    run_child("detached", detached, ITEMS(detached), 0, NO_FAULT);
    for (size_t i = 1; i < ITEMS(normal); ++i)
        run_child("ordinary", normal, i + 1, i, ERROR);
    run_child("ordinary", normal, 2, 1, WRONG_DATA);
    run_child("ordinary", normal, ITEMS(normal) - 2, ITEMS(normal) - 3, WRONG_DATA);

    const enum call keys[] = { KEY_JOIN, KEY_ADD, KEY_SEARCH, KEY_READ, KEY_REVOKE };
    key_case(keys, ITEMS(keys) - 1, ITEMS(keys), NO_FAULT, 0);
    key_case(keys, 1, 0, ERROR, -1);
    for (size_t i = 1; i < ITEMS(keys) - 1; ++i) {
        enum call partial[ITEMS(keys)];
        memcpy(partial, keys, (i + 1) * sizeof(*keys));
        partial[i + 1] = KEY_REVOKE;
        key_case(partial, i + 2, i, ERROR, -1);
    }
    if (argc == 1)
        key_case(keys, ITEMS(keys), 3, WRONG_DATA, -1);
    reset(keys + 4, 1, 1, NO_FAULT);
    assert(fixture_clear_keyring() == 0 && next == length);
    reset(keys + 4, 1, 0, ERROR);
    assert(fixture_clear_keyring() == -1 && next == length);
    return 0;
}
