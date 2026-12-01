#include "observer_proc_evidence.h"

#include <limits.h>
#include <string.h>

enum { RI_FDINFO_KEYS = 48, RI_STATUS_KEYS = 192, RI_STAT_FIELDS = 52 };

_Static_assert(sizeof(pid_t) == sizeof(int) && INT_MAX == INT32_MAX && (pid_t)-1 < 0,
               "unsupported native PID bounds");
_Static_assert(sizeof(uid_t) == sizeof(uint32_t) && (uid_t)-1 > 0
               && sizeof(gid_t) == sizeof(uint32_t) && (gid_t)-1 > 0,
               "unsupported native UID/GID bounds");

struct ri_proc_field {
    struct ri_proc_bytes key;
    struct ri_proc_bytes value;
};

static bool equal(struct ri_proc_bytes left, struct ri_proc_bytes right)
{
    return left.length == right.length
        && (left.length == 0 || memcmp(left.data, right.data, left.length) == 0);
}

static bool valid_record(struct ri_proc_bytes record, size_t maximum)
{
    if (!record.data || record.length == 0 || record.length > maximum
        || record.data[record.length - 1] != '\n')
        return false;
    for (size_t index = 0; index < record.length; ++index) {
        const uint8_t byte = record.data[index];
        if (byte == 0 || byte == '\r' || byte > 0x7f)
            return false;
    }
    return true;
}

static bool digit(uint8_t byte)
{
    return byte >= '0' && byte <= '9';
}

static bool key_byte(uint8_t byte)
{
    return digit(byte) || byte == '_' || (byte >= 'A' && byte <= 'Z')
        || (byte >= 'a' && byte <= 'z');
}

static bool read_fields(struct ri_proc_bytes record, struct ri_proc_field *fields,
                        size_t capacity, size_t *count)
{
    *count = 0;
    while (record.length != 0) {
        const uint8_t *line_end = memchr(record.data, '\n', record.length);
        if (!line_end || *count == capacity)
            return false;

        const size_t length = (size_t)(line_end - record.data);
        size_t colon = 0;
        while (colon < length && key_byte(record.data[colon]))
            ++colon;
        if (colon == 0 || colon == length || record.data[colon] != ':')
            return false;

        const struct ri_proc_bytes key = { record.data, colon };
        for (size_t index = 0; index < *count; ++index) {
            if (equal(fields[index].key, key))
                return false;
        }

        const struct ri_proc_bytes value = { record.data + colon + 1, length - colon - 1 };
        fields[(*count)++] = (struct ri_proc_field){ key, value };
        record.data += length + 1;
        record.length -= length + 1;
    }
    return true;
}

static struct ri_proc_bytes field(const struct ri_proc_field *fields, size_t count, const char *name)
{
    const struct ri_proc_bytes key = { (const uint8_t *)name, strlen(name) };
    for (size_t index = 0; index < count; ++index) {
        if (equal(fields[index].key, key))
            return fields[index].value;
    }
    return (struct ri_proc_bytes){ 0 };
}

static bool horizontal(uint8_t byte)
{
    return byte == ' ' || byte == '\t';
}

static struct ri_proc_bytes word(struct ri_proc_bytes *value)
{
    while (value->length != 0 && horizontal(value->data[0])) {
        ++value->data;
        --value->length;
    }
    size_t length = 0;
    while (length < value->length && !horizontal(value->data[length]))
        ++length;

    const struct ri_proc_bytes token = { value->data, length };
    if (length != 0) {
        value->data += length;
        value->length -= length;
    }
    return token;
}

static bool decimal(struct ri_proc_bytes word, uint64_t maximum, uint64_t *result)
{
    if (word.length == 0 || (word.length > 1 && word.data[0] == '0'))
        return false;
    uint64_t parsed = 0;
    for (size_t index = 0; index < word.length; ++index) {
        if (!digit(word.data[index]))
            return false;
        const uint64_t value = (uint64_t)(word.data[index] - '0');
        if (value > maximum || parsed > (maximum - value) / 10)
            return false;
        parsed = parsed * 10 + value;
    }
    *result = parsed;
    return true;
}

static bool single_decimal(struct ri_proc_bytes value, uint64_t maximum, uint64_t *result)
{
    const struct ri_proc_bytes token = word(&value);
    return decimal(token, maximum, result) && word(&value).length == 0;
}

static bool matches_decimal(struct ri_proc_bytes value, uint64_t expected)
{
    uint64_t parsed;
    return single_decimal(value, expected, &parsed) && parsed == expected;
}

static bool four_ids(struct ri_proc_bytes value, uint32_t ids[4])
{
    for (size_t index = 0; index < 4; ++index) {
        uint64_t parsed;
        if (!decimal(word(&value), UINT32_MAX, &parsed))
            return false;
        ids[index] = (uint32_t)parsed;
    }
    return word(&value).length == 0;
}

static bool mask(struct ri_proc_bytes value, uint64_t *result)
{
    const struct ri_proc_bytes token = word(&value);
    if (token.length != 16 || word(&value).length != 0)
        return false;

    uint64_t parsed = 0;
    for (size_t index = 0; index < token.length; ++index) {
        const uint8_t byte = token.data[index];
        if (digit(byte))
            parsed = (parsed << 4) | (uint64_t)(byte - '0');
        else if (byte >= 'a' && byte <= 'f')
            parsed = (parsed << 4) | (uint64_t)(byte - 'a' + 10);
        else
            return false;
    }
    *result = parsed;
    return true;
}

static bool pin_identity(const struct ri_child_pin *pin)
{
    return pin && pin->pid > 0 && pin->parent_pid > 0 && pin->start_ticks != 0;
}

static bool signed_stat(unsigned position)
{
    return (position >= 4 && position <= 8) || (position >= 16 && position <= 20)
        || position == 38 || position == 39 || position == 44 || position == 52;
}

static bool stat_field(struct ri_proc_bytes token, unsigned position, const struct ri_child_pin *pin)
{
    if (token.length == 0)
        return false;
    const bool allows_sign = signed_stat(position);
    const bool negative = token.data[0] == '-';
    if (negative) {
        ++token.data;
        --token.length;
        if (!allows_sign || position == 4 || position == 20)
            return false;
    }

    const uint64_t sign_offset = negative ? 1U : 0U;
    const uint64_t maximum = allows_sign ? (uint64_t)INT64_MAX + sign_offset : UINT64_MAX;
    uint64_t parsed;
    if (!decimal(token, maximum, &parsed) || (negative && parsed == 0))
        return false;

    switch (position) {
    case 4:
        return parsed == (uint64_t)pin->parent_pid;
    case 20:
        return parsed == 1;
    case 22:
        return parsed == pin->start_ticks;
    default:
        return true;
    }
}

static bool read_stat(struct ri_proc_bytes stat, const struct ri_child_pin *pin, uint8_t *state)
{
    if (!valid_record(stat, RI_STAT_BYTES))
        return false;

    const uint8_t *start = memchr(stat.data, ' ', stat.length);
    if (!start)
        return false;
    const size_t pid_length = (size_t)(start - stat.data);
    uint64_t pid;
    if (stat.length - pid_length < 3 || start[1] != '('
        || !decimal((struct ri_proc_bytes){ stat.data, pid_length }, INT_MAX, &pid)
        || pid != (uint64_t)pin->pid)
        return false;

    const uint8_t *close = stat.data + stat.length - 1;
    while (close > start + 1 && *close != ')')
        --close;
    const uint8_t *last = stat.data + stat.length - 1;
    if (close == start + 1 || (size_t)(last - close) < 4 || close[1] != ' ' || close[3] != ' ')
        return false;

    const uint8_t *token = close + 4;
    for (unsigned position = 4; position <= RI_STAT_FIELDS; ++position) {
        const uint8_t *end = position == RI_STAT_FIELDS
            ? last : memchr(token, ' ', (size_t)(last - token));
        if (!end || !stat_field((struct ri_proc_bytes){ token, (size_t)(end - token) }, position, pin))
            return false;
        if (position != RI_STAT_FIELDS)
            token = end + 1;
    }
    *state = close[2];
    return true;
}

bool ri_parse_child_binding(struct ri_proc_bytes fdinfo, struct ri_proc_bytes stat,
                            const struct ri_child_pin *pin)
{
    uint8_t state;
    if (!pin_identity(pin) || !read_stat(stat, pin, &state) || !valid_record(fdinfo, RI_FDINFO_BYTES))
        return false;
    if (state != 'R' && state != 'S' && state != 'D' && state != 'T' && state != 'Z')
        return false;

    struct ri_proc_field fields[RI_FDINFO_KEYS];
    size_t count;
    return read_fields(fdinfo, fields, RI_FDINFO_KEYS, &count)
        && matches_decimal(field(fields, count, "Pid"), (uint64_t)pin->pid)
        && matches_decimal(field(fields, count, "NSpid"), (uint64_t)pin->pid);
}

static bool valid_label(struct ri_proc_bytes label)
{
    if (!label.data || label.length == 0 || label.length > RI_LABEL_BYTES)
        return false;

    size_t text = label.length;
    if (label.data[text - 1] == 0 || label.data[text - 1] == '\n')
        --text;
    if (text == 0)
        return false;
    for (size_t index = 0; index < text; ++index) {
        if (label.data[index] < '!' || label.data[index] > '~')
            return false;
    }
    return true;
}

static bool read_status(struct ri_proc_bytes status, const struct ri_child_pin *pin,
                        struct ri_child_state *observed)
{
    struct ri_proc_field fields[RI_STATUS_KEYS];
    size_t count;
    if (!read_fields(status, fields, RI_STATUS_KEYS, &count))
        return false;

    const struct ri_proc_bytes stopped = { (const uint8_t *)"\tT (stopped)", sizeof "\tT (stopped)" - 1 };
    const uint64_t pid = (uint64_t)pin->pid;
    struct ri_proc_bytes groups = field(fields, count, "Groups");
    if (!equal(field(fields, count, "State"), stopped)
        || !matches_decimal(field(fields, count, "Pid"), pid)
        || !matches_decimal(field(fields, count, "PPid"), (uint64_t)pin->parent_pid)
        || !matches_decimal(field(fields, count, "Tgid"), pid)
        || !matches_decimal(field(fields, count, "NSpid"), pid)
        || !matches_decimal(field(fields, count, "TracerPid"), 0)
        || !matches_decimal(field(fields, count, "Threads"), 1)
        || !groups.data || word(&groups).length != 0)
        return false;

    uint32_t uids[4];
    uint32_t gids[4];
    uint64_t seccomp;
    uint64_t nnp;
    if (!four_ids(field(fields, count, "Uid"), uids)
        || !four_ids(field(fields, count, "Gid"), gids)
        || !mask(field(fields, count, "CapInh"), &observed->inheritable)
        || !mask(field(fields, count, "CapPrm"), &observed->permitted)
        || !mask(field(fields, count, "CapEff"), &observed->effective)
        || !mask(field(fields, count, "CapBnd"), &observed->bounding)
        || !mask(field(fields, count, "CapAmb"), &observed->ambient)
        || !single_decimal(field(fields, count, "Seccomp"), 2, &seccomp)
        || !single_decimal(field(fields, count, "NoNewPrivs"), 1, &nnp))
        return false;

    for (size_t index = 0; index < 4; ++index) {
        observed->uid[index] = (uid_t)uids[index];
        observed->gid[index] = (gid_t)gids[index];
    }
    observed->seccomp = (unsigned)seccomp;
    observed->no_new_privs = nnp == 1;
    return true;
}

bool ri_parse_stopped_child(struct ri_proc_bytes stat, struct ri_proc_bytes status,
                            struct ri_proc_bytes label, const struct ri_child_pin *pin,
                            struct ri_proc_bytes expected_label, struct ri_child_state *result)
{
    uint8_t state;
    if (!result || !pin_identity(pin) || !valid_label(label) || !valid_label(expected_label)
        || !equal(label, expected_label) || !read_stat(stat, pin, &state) || state != 'T'
        || !valid_record(status, RI_STATUS_BYTES))
        return false;

    struct ri_child_state observed = {
        .pid = pin->pid,
        .parent_pid = pin->parent_pid,
        .start_ticks = pin->start_ticks,
    };
    if (!read_status(status, pin, &observed))
        return false;
    *result = observed;
    return true;
}
