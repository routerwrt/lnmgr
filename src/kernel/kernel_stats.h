#pragma once

#include <stdint.h>

/* The stable initial eight fields of IFLA_STATS64. */
struct link_stats {
    uint64_t rx_packets, tx_packets, rx_bytes, tx_bytes;
    uint64_t rx_errors, tx_errors, rx_dropped, tx_dropped;
};

typedef void (*link_stats_fn)(const char *name,
                              const struct link_stats *stats, void *arg);

/* One fresh rtnetlink request: NULL name = dump, otherwise one interface.
 * Callback is invoked only for available 64-bit counters; no cache.
 * On failure callers must discard any partial results. */
int kernel_stats_snapshot(const char *name, link_stats_fn fn, void *arg);
