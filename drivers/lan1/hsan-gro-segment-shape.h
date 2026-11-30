/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HSAN_GRO_SEGMENT_SHAPE_H
#define HSAN_GRO_SEGMENT_SHAPE_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdbool.h>
#endif

/* Only for a continuation admitted by the existing metadata and assembly
 * checks. An intermediate segment fills one buffer, not the remainder.
 * A final segment must complete the expected length exactly.
 */
static inline bool
hsan_gro_continuation_fits(unsigned int len, unsigned int remaining,
                           unsigned int buffer_size, bool end)
{
    if (!len || len > remaining)
        return false;
    if (end)
        return len == remaining;
    return len == buffer_size && len != remaining;
}
#endif
