#ifndef OBSERVER_PROC_EVIDENCE_H
#define OBSERVER_PROC_EVIDENCE_H

#include "observer_bootstrap.h"

#include <stddef.h>

enum {
    RI_FDINFO_BYTES = 1024,
    RI_STAT_BYTES = 4096,
    RI_STATUS_BYTES = 16384,
    RI_LABEL_BYTES = 256,
};

struct ri_proc_bytes {
    const uint8_t *data;
    size_t length;
};

/* Validates supplied identity bytes. The caller separately proves custody. */
bool ri_parse_child_binding(struct ri_proc_bytes fdinfo, struct ri_proc_bytes stat,
                            const struct ri_child_pin *pin);

/* Failure leaves result untouched. Success leaves enforcement unasserted. */
bool ri_parse_stopped_child(struct ri_proc_bytes stat, struct ri_proc_bytes status,
                            struct ri_proc_bytes label, const struct ri_child_pin *pin,
                            struct ri_proc_bytes expected_label, struct ri_child_state *result);

#endif
