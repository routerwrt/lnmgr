#include <errno.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/if.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>

#include "kernel/kernel_ethtool.h"

const char *const offload_names[OFF_COUNT] = {
    [OFF_GRO] = "gro", [OFF_GSO] = "gso", [OFF_TSO] = "tso",
    [OFF_LRO] = "lro", [OFF_RX] = "rx", [OFF_TX] = "tx",
    [OFF_RXVLAN] = "rxvlan", [OFF_TXVLAN] = "txvlan", [OFF_SG] = "sg",
};

/* The ethtool -K shorthand groups, expressed in kernel feature names,
 * not private NETIF_F bit numbers. A wildcard matches any middle/suffix. */
static const char *const patterns[OFF_COUNT] = {
    [OFF_GRO] = "rx-gro",
    [OFF_GSO] = "tx-generic-segmentation",
    [OFF_TSO] = "tx-tcp*-segmentation",
    [OFF_LRO] = "rx-lro",
    [OFF_RX] = "rx-checksum",
    [OFF_TX] = "tx-checksum-*",
    [OFF_RXVLAN] = "rx-vlan-hw-parse",
    [OFF_TXVLAN] = "tx-vlan-hw-insert",
    [OFF_SG] = "tx-scatter-gather*",
};

static unsigned int field_for_name(const unsigned char *raw)
{
    char name[ETH_GSTRING_LEN + 1];
    memcpy(name, raw, ETH_GSTRING_LEN);
    name[ETH_GSTRING_LEN] = 0;
    for (unsigned int i = 0; i < OFF_COUNT; i++) {
        const char *p = patterns[i], *star = strchr(p, '*');
        if (!star) {
            if (!strcmp(name, p))
                return OFF_BIT(i);
            continue;
        }
        size_t prefix = star - p, suffix = strlen(star + 1);
        size_t len = strlen(name);
        if (len >= prefix + suffix && !memcmp(name, p, prefix) &&
            !strcmp(name + len - suffix, star + 1))
            return OFF_BIT(i);
    }
    return 0;
}

static int ethtool_ioctl(int fd, struct ifreq *ifr, void *data)
{
    ifr->ifr_data = data;
    int ret = ioctl(fd, SIOCETHTOOL, ifr);
    return ret < 0 ? -errno : ret;
}

static int ethtool_features(const char *name, const struct offload_attrs *attrs,
                            struct offload_attrs *observed)
{
    if (!name || !*name || strlen(name) >= IFNAMSIZ)
        return -EINVAL;

    struct ifreq ifr = {0};
    memcpy(ifr.ifr_name, name, strlen(name) + 1);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;

    union {
        struct ethtool_sset_info info;
        unsigned char buf[sizeof(struct ethtool_sset_info) + sizeof(uint32_t)];
    } set = {0};
    struct ethtool_gstrings *names = NULL;
    struct ethtool_gfeatures *state = NULL;
    struct ethtool_sfeatures *req = NULL;
    set.info.cmd = ETHTOOL_GSSET_INFO;
    set.info.sset_mask = UINT64_C(1) << ETH_SS_FEATURES;
    int ret = ethtool_ioctl(fd, &ifr, &set);
    if (ret < 0)
        goto out;
    if (!(set.info.sset_mask & (UINT64_C(1) << ETH_SS_FEATURES)) ||
        !set.info.data[0]) {
        ret = -EOPNOTSUPP;
        goto out;
    }

    /* The kernel supplies a small table, currently under 128 features.
     * Bound allocations even if the kernel reports an unexpected size. */
    unsigned int count = set.info.data[0];
    if (count > 1024) {
        ret = -EOVERFLOW;
        goto out;
    }
    unsigned int blocks = (count + 31) / 32;
    names = calloc(1, sizeof(*names) + count * ETH_GSTRING_LEN);
    state = calloc(1, sizeof(*state) + blocks * sizeof(state->features[0]));
    if (attrs)
        req = calloc(1, sizeof(*req) + blocks * sizeof(req->features[0]));
    if (!names || !state || (attrs && !req)) {
        ret = -ENOMEM;
        goto out;
    }
    names->cmd = ETHTOOL_GSTRINGS;
    names->string_set = ETH_SS_FEATURES;
    names->len = count;
    ret = ethtool_ioctl(fd, &ifr, names);
    if (ret < 0)
        goto out;
    state->cmd = ETHTOOL_GFEATURES;
    state->size = blocks;
    ret = ethtool_ioctl(fd, &ifr, state);
    if (ret < 0)
        goto out;
    if (names->len != count || state->size != blocks) {
        ret = -EPROTO;
        goto out;
    }

    if (observed) {
        for (unsigned int i = 0; i < count; i++) {
            unsigned int group = field_for_name(names->data + i * ETH_GSTRING_LEN);
            observed->fields |= group;
            if (state->features[i / 32].active & (UINT32_C(1) << (i % 32)))
                observed->enabled |= group;
        }
        ret = 0;
        goto out;
    }

    req->cmd = ETHTOOL_SFEATURES;
    req->size = blocks;
    unsigned int known = 0, active = 0;
    bool changed = false;
    for (unsigned int i = 0; i < count; i++) {
        unsigned int group = field_for_name(names->data + i * ETH_GSTRING_LEN);
        if (!(group & attrs->fields))
            continue;
        uint32_t bit = UINT32_C(1) << (i % 32);
        const struct ethtool_get_features_block *s = &state->features[i / 32];
        struct ethtool_set_features_block *r = &req->features[i / 32];
        known |= group;
        if (s->active & bit)
            active |= group;
        bool enable = !!(attrs->enabled & group);
        if (!(s->available & bit) || (s->never_changed & bit))
            continue;
        /* Update requested (wanted) state even if dependencies currently
         * keep the effective bit off. Omitted groups remain untouched. */
        if (!!(s->requested & bit) != enable ||
            !!(s->active & bit) != enable) {
            changed = true;
            r->valid |= bit;
            if (enable)
                r->requested |= bit;
        }
    }
    if (known != attrs->fields) {
        ret = -EOPNOTSUPP;
        goto out;
    }
    if (changed) {
        /* One batch gives the kernel a consistent view of dependencies. */
        ret = ethtool_ioctl(fd, &ifr, req);
        if (ret < 0)
            goto out;
        /* Even a nonnegative ioctl may mean the driver declined changes.
         * Verify effective group state once, not as a monitoring loop. */
        state->size = blocks;
        ret = ethtool_ioctl(fd, &ifr, state);
        if (ret < 0)
            goto out;
        if (state->size != blocks) {
            ret = -EPROTO;
            goto out;
        }
        active = 0;
        for (unsigned int i = 0; i < count; i++)
            if (state->features[i / 32].active & (UINT32_C(1) << (i % 32)))
                active |= field_for_name(names->data + i * ETH_GSTRING_LEN);
    }
    /* A group is active if any matching kernel feature is active.
     * A fixed feature already in the requested state is a valid no-op. */
    ret = (active & attrs->fields) == attrs->enabled ? 0 : -EOPNOTSUPP;
out:
    free(req);
    free(state);
    free(names);
    close(fd);
    return ret;
}


int kernel_ethtool_set(const char *name, const struct offload_attrs *attrs)
{
    if (!attrs || (attrs->fields & ~OFF_MASK) ||
        (attrs->enabled & ~attrs->fields))
        return -EINVAL;
    return attrs->fields ? ethtool_features(name, attrs, NULL) : 0;
}

int kernel_ethtool_get(const char *name, struct offload_attrs *observed)
{
    if (!observed)
        return -EINVAL;
    *observed = (struct offload_attrs){0};
    return ethtool_features(name, NULL, observed);
}


const char *const ethtool_param_names[ET_PARAMS_COUNT][4] = {
    [ET_PARAMS_CHANNELS] = { "rx", "tx", "other", "combined" },
    [ET_PARAMS_RINGS] = { "rx", "rx-mini", "rx-jumbo", "tx" },
    [ET_PARAMS_PAUSE] = { "autoneg", "rx", "tx", NULL },
};

/* All eleven parameters are u32 in UAPI. Use named field offsets rather
 * than assuming the layout of the channel/ring/pause structures. */
static const struct {
    uint32_t get, set;
    size_t offset[4], max_offset[4];
} param_specs[ET_PARAMS_COUNT] = {
    [ET_PARAMS_CHANNELS] = {
        ETHTOOL_GCHANNELS, ETHTOOL_SCHANNELS,
        { offsetof(struct ethtool_channels, rx_count),
          offsetof(struct ethtool_channels, tx_count),
          offsetof(struct ethtool_channels, other_count),
          offsetof(struct ethtool_channels, combined_count) },
        { offsetof(struct ethtool_channels, max_rx),
          offsetof(struct ethtool_channels, max_tx),
          offsetof(struct ethtool_channels, max_other),
          offsetof(struct ethtool_channels, max_combined) },
    },
    [ET_PARAMS_RINGS] = {
        ETHTOOL_GRINGPARAM, ETHTOOL_SRINGPARAM,
        { offsetof(struct ethtool_ringparam, rx_pending),
          offsetof(struct ethtool_ringparam, rx_mini_pending),
          offsetof(struct ethtool_ringparam, rx_jumbo_pending),
          offsetof(struct ethtool_ringparam, tx_pending) },
        { offsetof(struct ethtool_ringparam, rx_max_pending),
          offsetof(struct ethtool_ringparam, rx_mini_max_pending),
          offsetof(struct ethtool_ringparam, rx_jumbo_max_pending),
          offsetof(struct ethtool_ringparam, tx_max_pending) },
    },
    [ET_PARAMS_PAUSE] = {
        ETHTOOL_GPAUSEPARAM, ETHTOOL_SPAUSEPARAM,
        { offsetof(struct ethtool_pauseparam, autoneg),
          offsetof(struct ethtool_pauseparam, rx_pause),
          offsetof(struct ethtool_pauseparam, tx_pause) },
    },
};

union param_data {
    uint32_t cmd;
    struct ethtool_channels channels;
    struct ethtool_ringparam rings;
    struct ethtool_pauseparam pause;
};

static uint32_t param_value(const union param_data *data,
                            enum ethtool_param_kind kind, unsigned i)
{
    uint32_t value;
    memcpy(&value, (const char *)data + param_specs[kind].offset[i], sizeof(value));
    return value;
}

int kernel_ethtool_params_get(const char *name, enum ethtool_param_kind kind,
                              struct ethtool_param_observation *obs)
{
    if (!name || !*name || strlen(name) >= IFNAMSIZ || !obs ||
        (unsigned)kind >= ET_PARAMS_COUNT)
        return -EINVAL;
    *obs = (struct ethtool_param_observation){0};
    struct ifreq ifr = {0};
    memcpy(ifr.ifr_name, name, strlen(name) + 1);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;
    union param_data data = { .cmd = param_specs[kind].get };
    int ret = ethtool_ioctl(fd, &ifr, &data);
    close(fd);
    if (ret < 0)
        return ret;
    for (unsigned i = 0; i < (kind == ET_PARAMS_PAUSE ? 3u : 4u); i++) {
        obs->value[i] = param_value(&data, kind, i);
        if (kind != ET_PARAMS_PAUSE)
            memcpy(&obs->max[i], (const char *)&data + param_specs[kind].max_offset[i],
                   sizeof(obs->max[i]));
        else
            obs->value[i] = !!obs->value[i];
    }
    return 0;
}

int kernel_ethtool_params_set(const char *name, enum ethtool_param_kind kind,
                              const struct ethtool_params *params)
{
    if (!name || !*name || strlen(name) >= IFNAMSIZ || !params ||
        (unsigned)kind >= ET_PARAMS_COUNT ||
        (params->fields & ~(kind == ET_PARAMS_PAUSE ? 7u : 15u)))
        return -EINVAL;
    if (!params->fields)
        return 0;
    if (kind == ET_PARAMS_PAUSE)
        for (unsigned i = 0; i < 3; i++)
            if ((params->fields & (1u << i)) && params->value[i] > 1)
                return -EINVAL;

    struct ifreq ifr = {0};
    memcpy(ifr.ifr_name, name, strlen(name) + 1);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;

    union param_data data = { .cmd = param_specs[kind].get };
    int ret = ethtool_ioctl(fd, &ifr, &data);
    if (ret < 0)
        goto out;
    bool changed = false;
    for (unsigned i = 0; i < 4; i++) {
        if (!(params->fields & (1u << i)))
            continue;
        if (param_value(&data, kind, i) == params->value[i])
            continue;
        memcpy((char *)&data + param_specs[kind].offset[i],
               &params->value[i], sizeof(params->value[i]));
        changed = true;
    }
    if (!changed) {
        ret = 0;
        goto out;
    }
    data.cmd = param_specs[kind].set;
    ret = ethtool_ioctl(fd, &ifr, &data);
    if (ret < 0)
        goto out;
    /* Drivers can round or decline parameters even after accepting SET.
     * Verify requested fields once, without reconciling omitted fields. */
    data = (union param_data){ .cmd = param_specs[kind].get };
    ret = ethtool_ioctl(fd, &ifr, &data);
    if (ret < 0)
        goto out;
    ret = 0;
    for (unsigned i = 0; i < 4; i++)
        if ((params->fields & (1u << i)) &&
            param_value(&data, kind, i) != params->value[i]) {
            ret = -EOPNOTSUPP;
            break;
        }
out:
    close(fd);
    return ret;
}
