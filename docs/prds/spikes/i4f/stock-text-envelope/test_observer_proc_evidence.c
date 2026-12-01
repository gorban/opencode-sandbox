#include "observer_proc_evidence.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#define BYTES(text) ((struct ri_proc_bytes){ (const uint8_t *)(text), sizeof(text) - 1 })
#define FIELDS_4_8 "123 5 6 0 -1 "
#define FIELDS_9_15 "0 0 0 0 0 0 0 "
#define FIELDS_16_22 "0 0 20 0 1 0 777 "
#define FIELDS_23_25 "4096 1 18446744073709551615 "
#define FIELDS_26_37 "0 0 0 0 0 0 0 0 0 0 0 0 "
#define FIELDS_38_44 "-9223372036854775808 0 17 0 0 0 0 "
#define FIELDS_45_52 "0 0 0 0 0 0 0 0"
#define NUMBERS FIELDS_4_8 FIELDS_9_15 FIELDS_16_22 FIELDS_23_25 FIELDS_26_37 FIELDS_38_44 FIELDS_45_52
#define STAT(state) "321 (watcher ) x (\ncomm) " state " " NUMBERS "\n"
#define FDINFO "pos:\t0\nflags:\t02000002\nmnt_id:\t2\nino:\t41\nPid:\t321\nNSpid:\t321\n"
#define STATUS \
    "Name:\tobserver\nState:\tT (stopped)\nTgid:\t321\nPid:\t321\nPPid:\t123\nTracerPid:\t0\n" \
    "Uid:\t701\t701\t701\t701\nGid:\t702\t702\t702\t702\nGroups:\t \n" \
    "NSpid:\t321\nThreads:\t1\nCapInh:\t0000000000000000\nCapPrm:\t0000000000200000\n" \
    "CapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\n" \
    "NoNewPrivs:\t1\nSeccomp:\t0\n"
#define LABEL "system_u:system_r:observer_t:s0\0"

static const struct ri_child_pin pin = { 8, 321, 123, 777, 701, 702, true };

static struct ri_proc_bytes changed(const char *source, const char *from, const char *to,
                                   char *buffer, size_t capacity)
{
    const char *replacement = strstr(source, from);
    assert(replacement);
    const size_t prefix = (size_t)(replacement - source);
    const size_t replacement_length = strlen(to);
    const char *tail = replacement + strlen(from);
    const size_t tail_length = strlen(tail);
    assert(prefix + replacement_length + tail_length < capacity);
    memcpy(buffer, source, prefix);
    memcpy(buffer + prefix, to, replacement_length);
    memcpy(buffer + prefix + replacement_length, tail, tail_length + 1);
    return (struct ri_proc_bytes){ (const uint8_t *)buffer, prefix + replacement_length + tail_length };
}

static bool bound(struct ri_proc_bytes fdinfo, struct ri_proc_bytes stat)
{
    return ri_parse_child_binding(fdinfo, stat, &pin);
}

static bool stopped(struct ri_proc_bytes stat, struct ri_proc_bytes status,
                    struct ri_proc_bytes label, struct ri_child_state *state)
{
    return ri_parse_stopped_child(stat, status, label, &pin, BYTES(LABEL), state);
}

static void reject_stopped(struct ri_proc_bytes stat, struct ri_proc_bytes status,
                           struct ri_proc_bytes label)
{
    struct ri_child_state state;
    uint8_t before[sizeof state];
    memset(&state, 0xa5, sizeof state);
    memcpy(before, &state, sizeof state);
    assert(!stopped(stat, status, label, &state));
    assert(memcmp(&state, before, sizeof state) == 0);
}

static void binding_states(void)
{
    const struct ri_proc_bytes allowed[] = {
        BYTES(STAT("R")), BYTES(STAT("S")), BYTES(STAT("D")), BYTES(STAT("T")), BYTES(STAT("Z")),
    };
    for (size_t index = 0; index < sizeof allowed / sizeof allowed[0]; ++index)
        assert(bound(BYTES(FDINFO), allowed[index]));
    assert(!bound(BYTES(FDINFO), BYTES(STAT("t"))));
    assert(!bound(BYTES(FDINFO), BYTES(STAT("X"))));
    assert(!bound(BYTES(FDINFO), BYTES(STAT("I"))));

    assert(!bound(BYTES("Pid:\t321\nNSpid:\t321\t456\n"), BYTES(STAT("T"))));
    assert(!bound(BYTES("Pid:\t-1\nNSpid:\t321\n"), BYTES(STAT("Z"))));
    assert(!bound(BYTES("Pid:\t+321\nNSpid:\t321\n"), BYTES(STAT("T"))));
    assert(!bound(BYTES("Pid:\t0321\nNSpid:\t321\n"), BYTES(STAT("T"))));
    assert(!bound(BYTES("Pid:\t321\nNSpid:\t322\n"), BYTES(STAT("T"))));
    assert(!bound(BYTES("Pid:\t2147483648\nNSpid:\t321\n"), BYTES(STAT("T"))));
    struct ri_child_pin maximum_pid = pin;
    maximum_pid.pid = INT32_MAX;
    assert(ri_parse_child_binding(BYTES("Pid:\t2147483647\nNSpid:\t2147483647\n"),
                                  BYTES("2147483647 (observer) T " NUMBERS "\n"), &maximum_pid));
}

static void exact_stat_grammar(void)
{
    char input[RI_STAT_BYTES + 1];
    const struct {
        const char *from;
        const char *to;
    } invalid[] = {
        { "321 (", "322 (" }, { "321 (", "-321 (" }, { "321 (", "0321 (" },
        { "321 (", "2147483648 (" },
        { ") T 123 ", ") T 124 " }, { ") T 123 ", ") T -123 " },
        { "20 0 1 0 777", "20 0 2 0 777" }, { "20 0 1 0 777", "20 0 1 0 778" },
        { "20 0 1 0 777", "20 0 1 0 -777" }, { "20 0 1 0 777", "20 0 1 0 +777" },
        { "-1 ", "-0 " }, { "-1 ", "-01 " }, { "-1 ", "+1 " }, { "-1 ", "  " },
        { "-9223372036854775808 ", "-9223372036854775809 " },
        { "-9223372036854775808 ", "9223372036854775808 " },
        { "18446744073709551615 ", "18446744073709551616 " },
        { "18446744073709551615 ", "-18446744073709551615 " },
        { FIELDS_45_52 "\n", "0\n" }, { FIELDS_45_52 "\n", FIELDS_45_52 " 0\n" },
        { FIELDS_45_52 "\n", FIELDS_45_52 "suffix\n" },
        { FIELDS_45_52 "\n", FIELDS_45_52 " \n" },
        { ") T ", ") T\t" }, { "x (\ncomm", "x (\rcomm" },
    };
    for (size_t index = 0; index < sizeof invalid / sizeof invalid[0]; ++index) {
        const struct ri_proc_bytes stat = changed(STAT("T"), invalid[index].from, invalid[index].to,
                                                 input, sizeof input);
        assert(!bound(BYTES(FDINFO), stat));
    }

    assert(bound(BYTES(FDINFO), BYTES("321 (observer) T " NUMBERS "\n")));
    assert(bound(BYTES(FDINFO), BYTES("321 () T " NUMBERS "\n")));
    assert(!bound(BYTES(FDINFO), BYTES("321 (comm\0inside) T " NUMBERS "\n")));
    const struct ri_proc_bytes stat = BYTES(STAT("T"));
    assert(!bound(BYTES(FDINFO), (struct ri_proc_bytes){ stat.data, stat.length - 1 }));
    assert(!bound(BYTES(FDINFO), (struct ri_proc_bytes){ stat.data, 3 }));
}

static void stopped_projection(void)
{
    struct ri_child_state state;
    memset(&state, 0, sizeof state);
    state.enforcing_domain_matches = true;
    assert(stopped(BYTES(STAT("T")), BYTES(STATUS), BYTES(LABEL), &state));
    assert(state.pid == 321 && state.parent_pid == 123 && state.start_ticks == 777);
    for (size_t index = 0; index < 4; ++index) {
        assert(state.uid[index] == 701 && state.gid[index] == 702);
    }
    assert(state.group_count == 0 && state.permitted == UINT64_C(0x200000));
    assert(state.inheritable == 0 && state.effective == 0 && state.bounding == 0 && state.ambient == 0);
    assert(state.seccomp == 0 && state.no_new_privs && !state.enforcing_domain_matches);

    char input[RI_STATUS_BYTES + 1];
    const struct ri_proc_bytes wide_uid = changed(STATUS, "Uid:\t701\t", "Uid:\t4294967295\t",
                                                 input, sizeof input);
    assert(stopped(BYTES(STAT("T")), wide_uid, BYTES(LABEL), &state) && state.uid[0] == UINT32_MAX);
    const struct ri_proc_bytes wide_gid = changed(STATUS, "Gid:\t702\t", "Gid:\t4294967295\t",
                                                 input, sizeof input);
    assert(stopped(BYTES(STAT("T")), wide_gid, BYTES(LABEL), &state) && state.gid[0] == UINT32_MAX);
    const struct ri_proc_bytes all_caps = changed(STATUS, "0000000000200000", "ffffffffffffffff",
                                                 input, sizeof input);
    assert(stopped(BYTES(STAT("T")), all_caps, BYTES(LABEL), &state) && state.permitted == UINT64_MAX);
    const struct ri_proc_bytes two = changed(STATUS, "Seccomp:\t0", "Seccomp:\t2", input, sizeof input);
    assert(stopped(BYTES(STAT("T")), two, BYTES(LABEL), &state) && state.seccomp == 2);
}

static void reject_stopped_mismatch(void)
{
    char input[RI_STATUS_BYTES + 1];
    const struct {
        const char *from;
        const char *to;
    } invalid[] = {
        { "State:\tT (stopped)", "State:\tt (tracing stop)" },
        { "State:\tT (stopped)", "State:\tZ (zombie)" },
        { "State:\tT (stopped)", "State: T (stopped)" },
        { "State:\tT (stopped)", "State:\tT (stopped) " },
        { "\nPid:\t321\n", "\nPid:\t999\n" },
        { "\nPPid:\t123\n", "\nPPid:\t999\n" },
        { "\nTgid:\t321\n", "\nTgid:\t999\n" },
        { "\nNSpid:\t321\n", "\nNSpid:\t321\t32\n" },
        { "\nTracerPid:\t0\n", "\nTracerPid:\t1\n" },
        { "\nTracerPid:\t0\n", "\n" },
        { "\nThreads:\t1\n", "\nThreads:\t2\n" },
        { "Uid:\t701\t", "Uid:\t4294967296\t" },
        { "Gid:\t702\t", "Gid:\t4294967296\t" },
        { "Uid:\t701\t701\t701\t701", "Uid:\t701\t701\t701" },
        { "Gid:\t702\t702\t702\t702", "Gid:\t702\t702\t702\t702\t702" },
        { "Groups:\t \n", "" }, { "Groups:\t \n", "Groups:\t0\n" },
        { "Groups:\t \n", "Groups:\v\n" },
        { "CapEff:\t0000000000000000\n", "" },
        { "0000000000200000", "000000000020000" },
        { "0000000000200000", "000000000020000A" },
        { "NoNewPrivs:\t1", "NoNewPrivs:\t2" },
        { "Seccomp:\t0", "Seccomp:\t3" }, { "Seccomp:\t0", "Seccomp:\t00" },
        { "Seccomp:\t0\n", "" },
        { "Name:\tobserver", "Name\tobserver" }, { "Name:\tobserver", "Na-me:\tobserver" },
        { "Name:\tobserver", "Na\rme:\tobserver" },
    };

    for (size_t index = 0; index < sizeof invalid / sizeof invalid[0]; ++index) {
        const struct ri_proc_bytes status = changed(STATUS, invalid[index].from, invalid[index].to,
                                                   input, sizeof input);
        reject_stopped(BYTES(STAT("T")), status, BYTES(LABEL));
    }
    reject_stopped(BYTES(STAT("t")), BYTES(STATUS), BYTES(LABEL));
    reject_stopped(BYTES(STAT("Z")), BYTES(STATUS), BYTES(LABEL));
    reject_stopped(BYTES(STAT("T")), BYTES(STATUS "Threads:\t1\n"), BYTES(LABEL));
    reject_stopped(BYTES(STAT("T")), BYTES(STATUS "Name:\tobserver\n"), BYTES(LABEL));
    reject_stopped(BYTES(STAT("T")), BYTES(STATUS "NewField:\t1\0\n"), BYTES(LABEL));
    reject_stopped(BYTES(STAT("T")), BYTES(STATUS "NewField:\t1"), BYTES(LABEL));
    assert(!bound(BYTES(FDINFO "Pid:\t321\n"), BYTES(STAT("T"))));
    assert(!bound(BYTES(FDINFO "flags:\t02000002\n"), BYTES(STAT("T"))));
    assert(!bound(BYTES(FDINFO ":\t0\n"), BYTES(STAT("T"))));
    assert(!bound(BYTES("Pid:\t321\r\nNSpid:\t321\n"), BYTES(STAT("T"))));
    assert(!bound(BYTES("Pid:\t321\0\nNSpid:\t321\n"), BYTES(STAT("T"))));
    assert(!bound(BYTES("Pid:\t321\nNSpid:\t321"), BYTES(STAT("T"))));
}

static struct ri_proc_bytes with_keys(struct ri_proc_bytes initial, size_t extras, uint8_t *buffer)
{
    memcpy(buffer, initial.data, initial.length);
    size_t length = initial.length;
    for (size_t index = 0; index < extras; ++index) {
        memcpy(buffer + length, "X000:\n", 6);
        buffer[length + 1] = (uint8_t)('0' + index / 100);
        buffer[length + 2] = (uint8_t)('0' + index / 10 % 10);
        buffer[length + 3] = (uint8_t)('0' + index % 10);
        length += 6;
    }
    return (struct ri_proc_bytes){ buffer, length };
}

static void caps_on_records(void)
{
    uint8_t data[RI_STATUS_BYTES + 1];
    assert(bound(with_keys(BYTES(FDINFO), 42, data), BYTES(STAT("T"))));
    assert(!bound(with_keys(BYTES(FDINFO), 43, data), BYTES(STAT("T"))));

    struct ri_child_state state;
    assert(stopped(BYTES(STAT("T")), with_keys(BYTES(STATUS), 174, data), BYTES(LABEL), &state));
    reject_stopped(BYTES(STAT("T")), with_keys(BYTES(STATUS), 175, data), BYTES(LABEL));

    const struct ri_proc_bytes fdinfo = BYTES(FDINFO "X:");
    memset(data, 'x', sizeof data);
    memcpy(data, fdinfo.data, fdinfo.length);
    data[RI_FDINFO_BYTES - 1] = '\n';
    data[RI_FDINFO_BYTES] = '\n';
    assert(bound((struct ri_proc_bytes){ data, RI_FDINFO_BYTES }, BYTES(STAT("T"))));
    assert(!bound((struct ri_proc_bytes){ data, RI_FDINFO_BYTES + 1 }, BYTES(STAT("T"))));
    assert(!bound(BYTES(FDINFO), (struct ri_proc_bytes){ data, RI_STAT_BYTES + 1 }));
    reject_stopped(BYTES(STAT("T")), (struct ri_proc_bytes){ data, RI_STATUS_BYTES + 1 }, BYTES(LABEL));
    reject_stopped(BYTES(STAT("T")), BYTES(STATUS), (struct ri_proc_bytes){ data, RI_LABEL_BYTES + 1 });
}

static void labels_and_api(void)
{
    struct ri_child_state state;
    reject_stopped(BYTES(STAT("T")), BYTES(STATUS), BYTES(""));
    reject_stopped(BYTES(STAT("T")), BYTES(STATUS), BYTES("system_u:system_r:observer_t:s0"));
    reject_stopped(BYTES(STAT("T")), BYTES(STATUS), BYTES("system_u:system_r:observer_t:s0\n"));
    reject_stopped(BYTES(STAT("T")), BYTES(STATUS), BYTES("system_u:system_r:other_t:s0\0"));
    reject_stopped(BYTES(STAT("T")), BYTES(STATUS), BYTES("system_u:system_r:observer_t:s0\0\n"));
    reject_stopped(BYTES(STAT("T")), BYTES(STATUS), BYTES("system_u:system_r:observ\xff" "er_t:s0\0"));
    assert(ri_parse_stopped_child(BYTES(STAT("T")), BYTES(STATUS), BYTES("label\n"),
                                  &pin, BYTES("label\n"), &state));
    assert(!ri_parse_stopped_child(BYTES(STAT("T")), BYTES(STATUS), BYTES("\0"),
                                   &pin, BYTES("\0"), &state));

    const struct ri_proc_bytes missing = { NULL, 19 };
    assert(!bound(missing, BYTES(STAT("T"))));
    assert(!bound(BYTES(FDINFO), missing));
    assert(!ri_parse_child_binding(BYTES(FDINFO), BYTES(STAT("T")), NULL));
    reject_stopped(BYTES(STAT("T")), missing, BYTES(LABEL));
    reject_stopped(BYTES(STAT("T")), BYTES(STATUS), missing);
    assert(!ri_parse_stopped_child(BYTES(STAT("T")), BYTES(STATUS), BYTES(LABEL), &pin, missing, &state));
    assert(!ri_parse_stopped_child(BYTES(STAT("T")), BYTES(STATUS), BYTES(LABEL), &pin, BYTES(LABEL), NULL));
    assert(!ri_parse_stopped_child(BYTES(STAT("T")), BYTES(STATUS), BYTES(LABEL),
                                   NULL, BYTES(LABEL), &state));
    struct ri_child_pin invalid = pin;
    invalid.start_ticks = 0;
    assert(!ri_parse_child_binding(BYTES(FDINFO), BYTES(STAT("T")), &invalid));
    invalid = pin;
    invalid.parent_pid = -1;
    assert(!ri_parse_stopped_child(BYTES(STAT("T")), BYTES(STATUS), BYTES(LABEL),
                                   &invalid, BYTES(LABEL), &state));
    invalid = pin;
    invalid.pid = 0;
    assert(!ri_parse_child_binding(BYTES(FDINFO), BYTES(STAT("T")), &invalid));
}

int main(void)
{
    binding_states();
    exact_stat_grammar();
    stopped_projection();
    reject_stopped_mismatch();
    caps_on_records();
    labels_and_api();
    puts("6 offline observer proc evidence test groups passed");
}
