/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HSAN_GRO_AUTO_REF_H
#define HSAN_GRO_AUTO_REF_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdbool.h>
#endif

enum hsan_gro_auto_phase {
    HSAN_GRO_AUTO_EMPTY, HSAN_GRO_AUTO_CANDIDATE, HSAN_GRO_AUTO_PENDING,
    HSAN_GRO_AUTO_ACTIVE, HSAN_GRO_AUTO_FAILED,
};

enum hsan_gro_auto_ref_action {
    HSAN_GRO_AUTO_KEEP_REF,
    HSAN_GRO_AUTO_DROP_RETIRED_REF,
    HSAN_GRO_AUTO_DROP_FAILED_REF,
};

/* Caller serializes updates with the existing software slot lock. */
static inline bool hsan_gro_auto_candidate_seen(unsigned int state,
                                                unsigned int *seen)
{
    return state == HSAN_GRO_AUTO_CANDIDATE && ++*seen >= 5U;
}

/* A failed age query is not evidence of age, even if data looks stale. */
static inline bool hsan_gro_auto_query_expired(int ret, unsigned int data)
{
    const unsigned int age = data & 7U;

    return !ret && age != 3U && age != 4U;
}

/* Action pertains only to the slot-owned CPU reference, never DMA. */
static inline enum hsan_gro_auto_ref_action
hsan_gro_auto_ref_result(int ret, bool release)
{
    if (ret)
        return HSAN_GRO_AUTO_DROP_FAILED_REF;
    if (release)
        return HSAN_GRO_AUTO_DROP_RETIRED_REF;
    return HSAN_GRO_AUTO_KEEP_REF;
}

enum hsan_gro_observation {
    HSAN_GRO_OBS_FULL,
    HSAN_GRO_OBS_CLAIM,
    HSAN_GRO_OBS_MATCH,
    HSAN_GRO_OBS_SEEN,
    HSAN_GRO_OBS_PROMOTE,
};

struct hsan_gro_observation_plan {
    enum hsan_gro_observation action;
    unsigned int slot;
    unsigned int seen;
};

/* Fold ordered, locked slot observations into a value-only plan. A match
 * wins over the first vacancy; only a candidate match changes its count.
 * No slot, CPU reference, or workqueue is touched here.
 */
static inline struct hsan_gro_observation_plan
hsan_gro_auto_plan_slot(struct hsan_gro_observation_plan plan,
                        unsigned int slot, unsigned int state,
                        bool same_tuple, unsigned int seen)
{
    if (!state) {
        if (plan.action == HSAN_GRO_OBS_FULL) {
            plan.action = HSAN_GRO_OBS_CLAIM;
            plan.slot = slot;
        }
        return plan;
    }
    if (!same_tuple)
        return plan;
    plan.slot = slot;
    if (state != HSAN_GRO_AUTO_CANDIDATE) {
        plan.action = HSAN_GRO_OBS_MATCH;
        return plan;
    }
    plan.action = hsan_gro_auto_candidate_seen(state, &seen) ?
                  HSAN_GRO_OBS_PROMOTE : HSAN_GRO_OBS_SEEN;
    plan.seen = seen;
    return plan;
}
#endif
