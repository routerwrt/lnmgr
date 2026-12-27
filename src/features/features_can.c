#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <linux/can.h>

#include "config.h"
#include "config_helper.h"
#include "graph.h"
#include "features/features_can.h"
#include "features/features_link_attrs.h"
#include "features/features_offload.h"
#include "kernel/kernel_virtual.h"

const char *const can_field_names[CF_COUNT] = {
    [CF_BITRATE] = "bitrate", [CF_SAMPLE_POINT] = "sample-point",
    [CF_DBITRATE] = "dbitrate", [CF_DSAMPLE_POINT] = "dsample-point",
    [CF_RESTART_MS] = "restart-ms", [CF_TERMINATION] = "termination",
};
const struct can_mode_desc can_modes[CAN_MODE_COUNT] = {
    {"loopback", CAN_CTRLMODE_LOOPBACK},
    {"listen-only", CAN_CTRLMODE_LISTENONLY},
    {"triple-sampling", CAN_CTRLMODE_3_SAMPLES},
    {"one-shot", CAN_CTRLMODE_ONE_SHOT},
    {"berr-reporting", CAN_CTRLMODE_BERR_REPORTING},
    {"fd", CAN_CTRLMODE_FD},
    {"fd-non-iso", CAN_CTRLMODE_FD_NON_ISO},
    {"presume-ack", CAN_CTRLMODE_PRESUME_ACK},
    {"cc-len8-dlc", CAN_CTRLMODE_CC_LEN8_DLC},
};

/* Avoid floating point/locale dependencies on small targets. Linux
 * represents the sample point in thousandths. Accept 0 or 0.xxx. */
static int sample_point(const char *js, const jsmntok_t *t, uint32_t *value)
{
    int len = t->end - t->start;
    const char *p = js + t->start;
    if (t->type != JSMN_PRIMITIVE || len < 1 || p[0] != '0')
        return -EINVAL;
    uint32_t v = 0;
    if (len != 1) {
        if (len < 3 || len > 5 || p[1] != '.')
            return -EINVAL;
        for (int i = 2; i < len; i++) {
            unsigned int d = (unsigned int)(p[i] - '0');
            if (d > 9)
                return -EINVAL;
            v = v * 10 + d;
        }
        for (int i = len; i < 5; i++)
            v *= 10;
    }
    *value = v;
    return 0;
}

static int can_parse(const char *js, const jsmntok_t *toks,
                     int *idx, struct node_tmp *n)
{
    const jsmntok_t *obj = &toks[*idx];
    if (obj->type != JSMN_OBJECT || !obj->size)
        return -EINVAL;
    struct feat_can *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;
    f->base.type = FEAT_CAN;
    struct can_attrs *a = &f->attrs;
    int i = *idx + 1;
    for (int j = 0; j < obj->size; j++) {
        const jsmntok_t *key = &toks[i++], *val = &toks[i];
        i = tok_skip(toks, i);
        unsigned int k;
        for (k = 0; k < CF_COUNT; k++)
            if (!jsoneq(js, key, can_field_names[k]))
                break;
        if (k < CF_COUNT) {
            uint32_t *v = &a->values[k];
            bool sample = k == CF_SAMPLE_POINT || k == CF_DSAMPLE_POINT;
            if ((a->fields & CAN_FIELD(k)) ||
                (sample ? sample_point(js, val, v) : tok_uint32(js, val, v)))
                goto invalid;
            if (((k == CF_BITRATE || k == CF_DBITRATE) &&
                 (!*v || *v == UINT32_MAX)) ||
                (k == CF_TERMINATION && *v > UINT16_MAX))
                goto invalid;
            a->fields |= CAN_FIELD(k);
        } else {
            for (k = 0; k < CAN_MODE_COUNT; k++)
                if (!jsoneq(js, key, can_modes[k].name))
                    break;
            int b;
            if (k == CAN_MODE_COUNT || (a->mask & can_modes[k].bit) ||
                tok_bool(js, val, &b))
                goto invalid;
            a->mask |= can_modes[k].bit;
            if (b)
                a->flags |= can_modes[k].bit;
        }
    }

    /* CAN FD uses one coherent transaction: nominal/data timing and FD.
     * Sample points belong to their corresponding bitrate. */
    if (((a->fields & CAN_FIELD(CF_SAMPLE_POINT)) && !(a->fields & CAN_FIELD(CF_BITRATE))) ||
        ((a->fields & CAN_FIELD(CF_DSAMPLE_POINT)) && !(a->fields & CAN_FIELD(CF_DBITRATE))) ||
        ((a->flags & CAN_CTRLMODE_FD) &&
         (!(a->fields & CAN_FIELD(CF_BITRATE)) || !(a->fields & CAN_FIELD(CF_DBITRATE)))) ||
        ((a->fields & CAN_FIELD(CF_DBITRATE)) && !(a->flags & CAN_CTRLMODE_FD)) ||
        ((a->flags & CAN_CTRLMODE_FD_NON_ISO) && !(a->flags & CAN_CTRLMODE_FD)))
        goto invalid;

    node_tmp_add_feature(n, &f->base);
    *idx = i;
    return 0;
invalid:
    free(f);
    return -EINVAL;
}

static int can_validate(struct graph *g, struct node *n, struct node_feature *f)
{
    (void)g;
    return n->kind == KIND_LINK_CAN && node_feature_find(n, FEAT_CAN) == f ?
           0 : FAIL_TOPOLOGY;
}
const struct node_feature_ops feature_can_ops = {
    .type = FEAT_CAN, .name = "can", .parse = can_parse, .validate = can_validate,
};

bool feature_can_kind(node_kind_t kind)
{
    return kind == KIND_LINK_CAN || kind == KIND_LINK_VCAN || kind == KIND_LINK_VXCAN;
}

int feature_can_validate_node(struct node *n)
{
    if (!feature_can_kind(n->kind))
        return 0;
    if (!kernel_virtual_name_valid(n->id) || n->topo.master || n->topo.parent ||
        node_feature_find(n, FEAT_LINK_ADDRESS) || node_feature_find(n, FEAT_ADDRESSES) ||
        node_feature_find(n, FEAT_ROUTES) || node_feature_find(n, FEAT_OFFLOAD) ||
        feature_ethtool_params_present(n))
        return -EINVAL;
    const struct feat_mtu *mtu = (const struct feat_mtu *)node_feature_find(n, FEAT_MTU);
    /* Physical controller MTU is selected by the kernel's FD mode. */
    if (mtu && (n->kind == KIND_LINK_CAN ||
                (mtu->mtu != CAN_MTU && mtu->mtu != CANFD_MTU)))
        return -EINVAL;
    return 0;
}

void feature_can_save(struct node *n, FILE *out)
{
    const struct feat_can *f = (const struct feat_can *)node_feature_find(n, FEAT_CAN);
    if (!f)
        return;
    const struct can_attrs *a = &f->attrs;
    bool first = true;
    fprintf(out, ", \"can\": {");
    for (unsigned int k = 0; k < CF_COUNT; k++) {
        if (!(a->fields & CAN_FIELD(k)))
            continue;
        fprintf(out, "%s \"%s\": ", first ? "" : ",", can_field_names[k]);
        first = false;
        if (k == CF_SAMPLE_POINT || k == CF_DSAMPLE_POINT)
            fprintf(out, "0.%03u", a->values[k]);
        else
            fprintf(out, "%u", a->values[k]);
    }
    for (unsigned int k = 0; k < CAN_MODE_COUNT; k++) {
        if (!(a->mask & can_modes[k].bit))
            continue;
        fprintf(out, "%s \"%s\": %s", first ? "" : ",", can_modes[k].name,
                a->flags & can_modes[k].bit ? "true" : "false");
        first = false;
    }
    fprintf(out, " }");
}
