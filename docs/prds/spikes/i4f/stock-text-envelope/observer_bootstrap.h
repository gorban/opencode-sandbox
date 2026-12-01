#ifndef OBSERVER_BOOTSTRAP_H
#define OBSERVER_BOOTSTRAP_H

#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

enum { RI_RELEASE_BYTE = 0xa7, RI_CAP_LAST_PIN = 40 };
#define RI_CAP_BIT(capability) (UINT64_C(1) << (capability))

struct ri_pipe_pin {
    uint64_t device;
    uint64_t inode;
};

struct ri_launch_fds {
    int result_writer;
    int release_reader;
    int inherited_result_reader; /* -1 means absent. */
    int inherited_release_writer; /* -1 means absent. */
};

struct ri_fd_operations {
    bool (*close_and_verify)(void *, int fd);
    bool (*is_closed)(void *, int fd);
    bool (*write_release_byte)(void *, int fd, uint8_t value);
    int (*read_release_byte)(void *, int fd, uint8_t *value); /* -1, 0 or 1 */
    int (*get_fd_flags)(void *, int fd);
    bool (*clear_fd3_cloexec)(void *);
    bool (*move_writer_to_fd3)(void *, int original);
    bool (*verify_blocking_writer)(void *, int fd, struct ri_pipe_pin expected);
    bool (*close_others_and_verify_fd3_only)(void *);
    bool (*verify_fd3_only)(void *); /* Does not modify inherited descriptors. */
};

bool ri_owner_release(const struct ri_fd_operations *fd, void *ctx,
                      int result_writer, int release_writer);
bool ri_launch_prepare_fd3(const struct ri_fd_operations *fd, void *ctx,
                           const struct ri_launch_fds *fds, struct ri_pipe_pin pipe);

struct ri_credential_operations {
    bool (*verify_root_setup_entry)(void *);
    bool (*set_masks)(void *, uint64_t permitted, uint64_t effective, uint64_t inheritable);
    bool (*drop_bounding)(void *, unsigned capability);
    bool (*clear_ambient)(void *);
    bool (*clear_supplemental_groups)(void *);
    bool (*set_all_gids)(void *, gid_t observer);
    bool (*set_keepcaps)(void *, bool enabled);
    bool (*set_all_uids)(void *, uid_t observer);
    bool (*set_nondumpable)(void *);
    bool (*set_and_verify_no_new_privs)(void *);
    bool (*stop_self)(void *); /* Successful return occurs after SIGCONT. */
};

struct ri_child_pin {
    int pidfd;
    pid_t pid;
    pid_t parent_pid;
    uint64_t start_ticks;
    uid_t uid;
    gid_t gid;
    bool no_new_privs;
};

struct ri_child_state {
    pid_t pid;
    pid_t parent_pid;
    uint64_t start_ticks;
    uid_t uid[4]; /* real, effective, saved, filesystem */
    gid_t gid[4];
    unsigned group_count;
    uint64_t permitted;
    uint64_t effective;
    uint64_t inheritable;
    uint64_t bounding;
    uint64_t ambient;
    unsigned seccomp;
    bool no_new_privs;
    bool enforcing_domain_matches;
};

struct ri_parent_operations {
    bool (*deadline_open)(void *);
    void (*fixed_backoff)(void *);
    bool (*wait_on_pidfd)(void *, int pidfd, unsigned flags, siginfo_t *info);
    bool (*read_stopped_child)(void *, const struct ri_child_pin *, struct ri_child_state *);
    bool (*continue_pidfd)(void *, int pidfd);
    bool (*kill_pidfd)(void *, int pidfd);
};

struct ri_parent_result {
    int status;
    bool child_reaped;
};

bool ri_bootstrap_before_fork(const struct ri_fd_operations *fd,
                              const struct ri_credential_operations *creds,
                              void *ctx, struct ri_pipe_pin pipe);
int ri_bootstrap_child(const struct ri_fd_operations *fd,
                       const struct ri_credential_operations *creds,
                       void *ctx, uid_t uid, gid_t gid);
struct ri_parent_result ri_bootstrap_parent(const struct ri_fd_operations *fd,
                                            const struct ri_credential_operations *creds,
                                            const struct ri_parent_operations *proc,
                                            void *ctx, const struct ri_child_pin *pin);

#endif
