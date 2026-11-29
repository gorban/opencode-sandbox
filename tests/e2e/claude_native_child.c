/* Deliberately synthetic holder for enforcing Linux fixture runs. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/keyctl.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define SESSION "1e45e658-f3af-4bd0-8adc-c1200db8d020"
#define SECRET "offline-only-credential"
#define USER_PREFIX "{\"type\":\"user\",\"uuid\":\""
#define USER_SUFFIX "\",\"parent_tool_use_id\":null,\"message\":{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"Reply with exactly: ok\"}]}}\n"

extern char **environ;

static int keyring_denied(void)
{
    const char description[] = "oc-claude-offline-session-probe";
    return syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_SESSION_KEYRING, "user", description, 0) == -1 &&
        errno == EPERM &&
        syscall(SYS_request_key, "user", description, NULL, KEY_SPEC_SESSION_KEYRING) == -1 &&
        errno == EPERM &&
        syscall(SYS_add_key, "user", description, "fixture", 7, KEY_SPEC_SESSION_KEYRING) == -1 &&
        errno == EPERM;
}

static int denied_child(long child)
{
    if (child == 0)
        _exit(25);
    if (child > 0) {
        waitpid(child, NULL, 0);
        return 0;
    }
    return errno == EPERM;
}

static int descendants_denied(void)
{
    struct clone_args args = { .exit_signal = SIGCHLD };
    if (!denied_child(syscall(SYS_clone, SIGCHLD, NULL, NULL, NULL, 0)) ||
        !denied_child(syscall(SYS_clone3, &args, sizeof(args))))
        return 0;
#ifdef SYS_fork
    if (!denied_child(syscall(SYS_fork)))
        return 0;
#endif
#ifdef SYS_vfork
    // Use libc to avoid sharing the raw syscall caller's stack after vfork.
    pid_t child = vfork();
    if (child == 0)
        _exit(25);
    if (!denied_child(child))
        return 0;
#endif
    return 1;
}

static int custody(void)
{
    const char *expected[] = {
        "HOME=/state", "XDG_CONFIG_HOME=/state", "XDG_CACHE_HOME=/state",
        "XDG_DATA_HOME=/state", "XDG_STATE_HOME=/state", "TMPDIR=/tmp",
        "CLAUDE_CONFIG_DIR=/state", "LANG=C.UTF-8", NULL
    };
    for (int i = 0; expected[i]; ++i) {
        if (!environ[i] || strcmp(environ[i], expected[i]) != 0)
            return 0;
    }
    if (environ[8] || access("/proc", F_OK) == 0 || access("/home", F_OK) == 0 ||
        access("/sandbox", F_OK) == 0 || access("/sys", F_OK) == 0)
        return 0;
    for (int fd = 3; fd < 64; ++fd) {
        if (fcntl(fd, F_GETFD) != -1 || errno != EBADF)
            return 0;
    }
    int probe = socket(AF_INET, SOCK_STREAM, 0);
    if (probe != -1 || errno != EPERM)
        return 0;
    struct rlimit core;
    if (getrlimit(RLIMIT_CORE, &core) || core.rlim_cur != 0 || core.rlim_max != 0)
        return 0;
    int profile = open("/profile", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    char marker[sizeof(SECRET)];
    if (profile < 0 || read(profile, marker, sizeof(marker)) != (ssize_t)sizeof(SECRET) - 1 ||
        memcmp(marker, SECRET, sizeof(SECRET) - 1) || close(profile))
        return 0;
    return open("/profile", O_RDWR | O_CLOEXEC) == -1 && (errno == EROFS || errno == EACCES);
}

static void print_init(void)
{
    puts("{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"" SESSION
         "\",\"model\":\"claude-fixture\",\"apiKeySource\":\"none\",\"tools\":[],"
         "\"mcp_servers\":[],\"plugins\":[]}");
    fflush(stdout);
}

static void print_turn(const char *message)
{
    puts("{\"type\":\"stream_event\",\"session_id\":\"" SESSION "\",\"event\":{"
         "\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}}");
    puts("{\"type\":\"assistant\",\"session_id\":\"" SESSION
         "\",\"message\":{\"role\":\"assistant\",\"model\":\"claude-fixture\","
         "\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]},\"parent_tool_use_id\":null}");
    printf("{\"type\":\"result\",\"subtype\":\"success\",\"session_id\":\"" SESSION
           "\",\"is_error\":false,\"num_turns\":1,\"stop_reason\":\"end_turn\","
           "\"result\":\"ok\",\"user_message_uuid\":\"%.36s\",\"usage\":{\"input_tokens\":6,"
           "\"output_tokens\":1,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":0},"
           "\"modelUsage\":{\"claude-fixture\":{\"inputTokens\":6,\"outputTokens\":1,"
           "\"cacheCreationInputTokens\":0,\"cacheReadInputTokens\":0,\"webSearchRequests\":0}},"
           "\"permission_denials\":[]}\n", message);
    fflush(stdout);
}

int main(int argc, char **argv)
{
    if (argc != 2 || !custody())
        return 10;
    if (!keyring_denied())
        return 26;
    if (strcmp(argv[1], "detached") != 0 && !descendants_denied())
        return 27;
    print_init();
    if (strcmp(argv[1], "blocked") == 0)
        for (;;)
            pause();
    char input[512];
    if (!fgets(input, sizeof(input), stdin) || getchar() != EOF ||
        strncmp(input, USER_PREFIX, sizeof(USER_PREFIX) - 1) ||
        strlen(input) != sizeof(USER_PREFIX) - 1 + 36 + sizeof(USER_SUFFIX) - 1 ||
        strcmp(input + sizeof(USER_PREFIX) - 1 + 36, USER_SUFFIX))
        return 11;
    if (strcmp(argv[1], "invalid") == 0) {
        fputs(SECRET, stderr);
        puts(SECRET);
        return 12;
    }
    print_turn(input + sizeof(USER_PREFIX) - 1);
    if (strcmp(argv[1], "nonzero") == 0)
        return 17;
    if (strcmp(argv[1], "detached") == 0) {
        int synced[2];
        if (pipe(synced))
            return 13;
        pid_t detached = fork();
        if (detached < 0)
            return 14;
        if (detached == 0) {
            close(synced[0]);
            if (setsid() < 0 || close(0) || close(1) || close(2) || write(synced[1], "1", 1) != 1)
                _exit(15);
            close(synced[1]);
            for (;;)
                pause();
        }
        char token;
        close(synced[1]);
        if (read(synced[0], &token, 1) != 1 || token != '1')
            return 16;
        close(synced[0]);
        close(0);
        close(1);
        close(2);
        for (;;)
            pause();
    }
    return 0;
}
