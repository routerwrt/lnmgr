#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#include "config.h"
#include "config_helper.h"
#include "features/features_bond.h"

static const char *const modes[] = {
    "balance-rr", "active-backup", "balance-xor", "broadcast",
    "802.3ad", "balance-tlb", "balance-alb", NULL
};
static const char *const policies[] = {
    "layer2", "layer3+4", "layer2+3", "encap2+3", "encap3+4",
    "vlan+srcmac", NULL
};
static const char *const rates[] = { "slow", "fast", NULL };
static const struct {
    const char *name;
    const char *const *values;
} options[BOND_OPTION_COUNT] = {
    [BOND_MODE] = { "mode", modes },
    [BOND_MIIMON] = { "miimon", NULL },
    [BOND_XMIT_HASH_POLICY] = { "xmit_hash_policy", policies },
    [BOND_LACP_RATE] = { "lacp_rate", rates },
    [BOND_MIN_LINKS] = { "min_links", NULL },
};

const char *bond_option_name(unsigned int opt)
{
    return opt < BOND_OPTION_COUNT ? options[opt].name : NULL;
}

const char *bond_option_value_name(unsigned int opt, uint32_t value)
{
    if (opt >= BOND_OPTION_COUNT || !options[opt].values)
        return NULL;
    const char *const *names = options[opt].values;
    for (uint32_t i = 0; names[i]; i++)
        if (i == value)
            return names[i];
    return NULL;
}

static int parse_value(const char *js, const jsmntok_t *v,
                       unsigned int option, uint32_t *value)
{
    const char *const *names = options[option].values;
    if (names) {
        for (unsigned int i = 0; names[i]; i++) {
            if (!jsoneq(js, v, names[i])) {
                *value = i;
                return 0;
            }
        }
        return -EINVAL;
    }
    /* Full unsigned Netlink range, with no signs, floats or exponents. */
    if (v->type != JSMN_PRIMITIVE || v->start == v->end)
        return -EINVAL;
    uint32_t num = 0;
    for (int i = v->start; i < v->end; i++) {
        unsigned int digit = (unsigned int)(js[i] - '0');
        if (digit > 9 || num > (UINT32_MAX - digit) / 10)
            return -EINVAL;
        num = num * 10 + digit;
    }
    *value = num;
    return 0;
}

static int bond_parse(const char *js, const jsmntok_t *toks,
                      int *idx, struct node_tmp *n)
{
    const jsmntok_t *obj = &toks[*idx];
    if (obj->type != JSMN_OBJECT)
        return -EINVAL;
    struct feat_bond *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;
    f->base.type = FEAT_BOND;

    int i = *idx + 1;
    for (int p = 0; p < obj->size; p++) {
        const jsmntok_t *key = &toks[i++];
        unsigned int opt;
        for (opt = 0; opt < BOND_OPTION_COUNT; opt++)
            if (!jsoneq(js, key, options[opt].name))
                break;
        if (opt == BOND_OPTION_COUNT || (f->attrs.mask & (1u << opt)) ||
            parse_value(js, &toks[i++], opt, &f->attrs.value[opt])) {
            free(f);
            return -EINVAL;
        }
        f->attrs.mask |= 1u << opt;
    }
    node_tmp_add_feature(n, &f->base);
    *idx = i;
    return 0;
}

static int bond_validate(struct graph *g, struct node *n,
                         struct node_feature *f)
{
    (void)g;
    if (n->kind != KIND_L2_BOND || node_feature_find(n, FEAT_BOND) != f)
        return FAIL_TOPOLOGY;
    return 0;
}

void feature_bond_save(struct node *n, FILE *out)
{
    const struct feat_bond *f =
        (const struct feat_bond *)node_feature_find(n, FEAT_BOND);
    if (!f)
        return;
    fprintf(out, ", \"bond\": {");
    bool first = true;
    for (unsigned int opt = 0; opt < BOND_OPTION_COUNT; opt++) {
        if (!(f->attrs.mask & (1u << opt)))
            continue;
        fprintf(out, "%s \"%s\": ", first ? "" : ",", options[opt].name);
        first = false;
        if (options[opt].values)
            fprintf(out, "\"%s\"", options[opt].values[f->attrs.value[opt]]);
        else
            fprintf(out, "%" PRIu32, f->attrs.value[opt]);
    }
    fprintf(out, " }");
}

const struct node_feature_ops feature_bond_ops = {
    .type = FEAT_BOND,
    .name = "bond",
    .parse = bond_parse,
    .validate = bond_validate,
};
