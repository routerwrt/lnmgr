#ifndef LNMGR_CONFIG_H
#define LNMGR_CONFIG_H

#include <stddef.h>
#include <stdint.h>

#include "graph.h"
#include "node.h"   /* for struct node_feature */

/* jsmn.h: declarations-only in headers */
#ifndef JSMN_HEADER
#define JSMN_HEADER
#include "json/jsmn.h"
#undef JSMN_HEADER
#else
#include "json/jsmn.h"
#endif


struct l2_vlan_tmp {
    uint16_t vid;
    bool untagged;
    bool pvid;
    struct l2_vlan_tmp *next;
};

struct node_tmp {
    char *id;
    size_t source_offset; /* file diagnostics, temporary only */
    node_kind_t     kind;
    node_type_t     type;
    int             have_kind;
    int             enabled;
    int             auto_up;

    char            **signals;
    int             signals_n;

    char            **requires;
    int             requires_n;

    /* Topology intent */
    char            *master_id;

    /* Feature intent (parsed, unresolved) */
    struct node_feature *features;

    struct node     *gn;
};

int config_load_file(struct graph *g, const char *path);
int config_add_node_json(struct graph *g, const char *js);
/* Report whether a successful ADD replaced all graph intent. */
int config_add_node_json_report(struct graph *g, const char *js, bool *flushed);
int config_replace_node_json(struct graph *g, const char *js);

void node_tmp_add_feature(struct node_tmp *n,
                          struct node_feature *f);

int parse_vlan_array(const char *js,
                     const jsmntok_t *toks,
                     int *idx,
                     struct l2_vlan_tmp **out);

void free_l2_vlan_tmp(struct l2_vlan_tmp *v);

void node_tmp_free(struct node_tmp *n);

#endif