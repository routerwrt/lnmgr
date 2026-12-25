#define JSMN_HEADER
#include "json/jsmn.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "features/features.h"
#include "config_helper.h"
#include "config.h"


void node_tmp_add_feature(struct node_tmp *n,
                          struct node_feature *f)
{
    f->next = n->features;
    n->features = f;
}

int parse_vlan_array(const char *js,
                     const jsmntok_t *toks,
                     int *idx,
                     struct l2_vlan_tmp **out)
{
    const jsmntok_t *a = &toks[*idx];
    if (a->type != JSMN_ARRAY)
        return -EINVAL;

    struct l2_vlan_tmp *head = NULL;

    int count = a->size;
    int i = *idx + 1;

    for (int n = 0; n < count; n++) {
        const jsmntok_t *o = &toks[i];
        if (o->type != JSMN_OBJECT)
            goto fail;

        struct l2_vlan_tmp *v = calloc(1, sizeof(*v));
        if (!v)
            goto fail;

        v->next = head;
        head = v;

        int pairs = o->size;
        i++;

        for (int p = 0; p < pairs; p++) {
            const jsmntok_t *k = &toks[i++];
            const jsmntok_t *val = &toks[i];

            if (jsoneq(js, k, "vid") == 0) {
                int vid;

                if (tok_int(js, val, &vid) < 0)
                    goto fail;

                if (vid < 1 || vid > 4094)
                    goto fail;

                v->vid = (uint16_t)vid;
            } else if (jsoneq(js, k, "untagged") == 0) {
                int untagged;
                if (tok_bool(js, val, &untagged) < 0)
                    goto fail;
                v->untagged = untagged;
            } else if (jsoneq(js, k, "pvid") == 0) {
                int pvid;
                if (tok_bool(js, val, &pvid) < 0)
                    goto fail;
                v->pvid = pvid;
            } else {
                goto fail;
            }

            i = tok_skip(toks, i);
        }

        if (!v->vid)
            goto fail;
    }

    *out = head;
    *idx = tok_skip(toks, *idx);
    return 0;

fail:
    free_l2_vlan_tmp(head);
    return -EINVAL;
}

void free_l2_vlan_tmp(struct l2_vlan_tmp *v)
{
    while (v) {
        struct l2_vlan_tmp *n = v->next;
        free(v);
        v = n;
    }
}

void node_tmp_free(struct node_tmp *n)
{
    if (!n)
        return;

    free(n->id);
    free(n->master_id);

    for (int i = 0; i < n->signals_n; i++)
        free(n->signals[i]);
    free(n->signals);

    for (int i = 0; i < n->requires_n; i++)
        free(n->requires[i]);
    free(n->requires);

    node_features_free(n->features);

    memset(n, 0, sizeof(*n));
}

static int parse_kind(const char *s,
                      node_kind_t *kind,
                      node_type_t *type)
{
    const struct node_kind_desc *d;

    d = node_kind_lookup_name(s);
    if (!d)
        return -1;

    *kind = d->kind;
    *type = d->type;
    return 0;
}

static int parse_string_array(const char *js, const jsmntok_t *toks, int *i,
                              char ***out, int *out_n)
{
    const jsmntok_t *a = &toks[*i];
    if (a->type != JSMN_ARRAY)
        return -1;

    int n = a->size;
    char **arr = calloc((size_t)n, sizeof(char *));
    if (!arr)
        return -1;

    int idx = *i + 1;
    for (int k = 0; k < n; k++) {
        if (toks[idx].type != JSMN_STRING) {
            for (int x = 0; x < k; x++) free(arr[x]);
                free(arr);

            return -1;
        }
        arr[k] = tok_strdup(js, &toks[idx]);
        if (!arr[k]) {
            for (int x = 0; x < k; x++) free(arr[x]);
                    free(arr);
 
                    return -1;
        }
        idx = tok_skip(toks, idx);
    }

    *out = arr;
    *out_n = n;
    *i = idx;
 
    return 0;
}

static int parse_feature(const char *js,
              const jsmntok_t *toks,
              int *idx,
              struct node_tmp *n)
{
    char key[64];
    const jsmntok_t *k = &toks[*idx - 1];

    if ((size_t)(k->end - k->start) >= sizeof(key))
        return -EINVAL;
    tok_strncpy(js, k, key, sizeof(key));

    const struct node_feature_ops *ops =
        node_feature_ops_lookup_name(key);

    if (!ops || !ops->parse)
        return -EINVAL;

    return ops->parse(js, toks, idx, n);
}

static int parse_node_object(const char *js,
                  const jsmntok_t *toks,
                  int *i,
                  struct node_tmp *out)
{
    const jsmntok_t *o = &toks[*i];
    if (o->type != JSMN_OBJECT)
        return -EINVAL;

    struct node_tmp n = {0};
    n.enabled  = 0;
    n.auto_up  = 0;
    n.have_kind = 0;

    int pairs = o->size;
    int idx = *i + 1;

    for (int p = 0; p < pairs; p++) {

        const jsmntok_t *k = &toks[idx++];
        const jsmntok_t *v = &toks[idx];

        if (k->type != JSMN_STRING) {
            node_tmp_free(&n);
            return -EINVAL;
        }

        /* ---------- core fields ---------- */

        if (jsoneq(js, k, "id") == 0) {
            if (v->type != JSMN_STRING) goto fail;

            n.id = tok_strdup(js, v);
            if (!n.id) goto fail;

            idx = tok_skip(toks, idx);
            continue;
        }

        if (jsoneq(js, k, "type") == 0) {
            if (v->type != JSMN_STRING) goto fail;

            char *ts = tok_strdup(js, v);
            if (!ts) goto fail;

            int rc = parse_kind(ts, &n.kind, &n.type);
            free(ts);

            if (rc < 0) goto fail;

            n.have_kind = 1;
            idx = tok_skip(toks, idx);
            continue;
        }

        if (jsoneq(js, k, "enabled") == 0) {
            int b;
            if (tok_bool(js, v, &b) < 0) goto fail;

            n.enabled = b;
            idx = tok_skip(toks, idx);
            continue;
        }

        if (jsoneq(js, k, "auto") == 0) {
            int b;
            if (tok_bool(js, v, &b) < 0) goto fail;

            n.auto_up = b;
            idx = tok_skip(toks, idx);
            continue;
        }

        if (jsoneq(js, k, "signals") == 0) {
            if (parse_string_array(js, toks,
                                   &idx,
                                   &n.signals,
                                   &n.signals_n) < 0)
                goto fail;
            continue;
        }

        if (jsoneq(js, k, "requires") == 0) {
            if (parse_string_array(js, toks,
                                   &idx,
                                   &n.requires,
                                   &n.requires_n) < 0)
                goto fail;
            continue;
        }

        /* ---------- feature dispatch ---------- */

        if (parse_feature(js, toks, &idx, &n) < 0)
                goto fail;
        continue;

        /* ---------- unknown key ---------- */
        goto fail;
    }

    /* ---------- required fields ---------- */

    if (!n.id || !n.have_kind)
        goto fail;

    *out = n;
    *i = idx;
    return 0;

fail:
    node_tmp_free(&n);
    return -EINVAL;
}

/* Read file into memory */
static int read_whole_file(const char *path, char **out, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;

    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return -1;
    }
    long sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return -1;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return -1;
    }

    char *buf = calloc(1, (size_t)sz + 1);
    if (!buf) {
        fclose(f);
        errno = ENOMEM;
        return -1;
    }

    size_t r = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (r != (size_t)sz) {
        free(buf);
        return -1;
    }

    buf[sz] = '\0';
    *out = buf;
    *out_len = (size_t)sz;
    return 0;
}

int config_load_file(struct graph *g, const char *path)
{
    char *js = NULL;
    size_t len = 0;

    if (read_whole_file(path, &js, &len) < 0)
        return -1;

    /* Token buffer: v1 keeps this fixed. Increase later if needed. */
    enum { TOKMAX = 2048 };
    jsmntok_t *toks = calloc(TOKMAX, sizeof(jsmntok_t));
    if (!toks) {
        free(js);
        errno = ENOMEM;
        return -1;
    }

    jsmn_parser p;
    jsmn_init(&p);
    int ntok = jsmn_parse(&p, js, len, toks, TOKMAX);
    if (ntok < 0) {
        free(toks); free(js);
        errno = EINVAL;
        return -1;
    }

    if (toks[0].type != JSMN_OBJECT) {
        free(toks); free(js);
        errno = EINVAL;
        return -1;
    }

    int version = -1;
    int flush = 0;

    /* First pass: parse top-level keys and collect node objects into tmps */
    struct node_tmp *nodes = NULL;
    int nodes_n = 0;

    int pairs = toks[0].size;
    int idx = 1;

    for (int pidx = 0; pidx < pairs; pidx++) {
        const jsmntok_t *k = &toks[idx++];
        const jsmntok_t *v = &toks[idx];

        if (k->type != JSMN_STRING)
                goto fail;

        if (jsoneq(js, k, "version") == 0) {
            if (tok_int(js, v, &version) < 0)
                goto fail;
            idx = tok_skip(toks, idx);
            continue;
        }

        if (jsoneq(js, k, "flush") == 0) {
            if (tok_bool(js, v, &flush) < 0)
                goto fail;
            idx = tok_skip(toks, idx);
            continue;
        }

        if (jsoneq(js, k, "nodes") == 0) {
            if (v->type != JSMN_ARRAY)
                goto fail;
            int n = v->size;

            nodes = calloc((size_t)n, sizeof(struct node_tmp));
            if (!nodes)
                goto fail;

            nodes_n = n;
            idx++; /* enter array */

            for (int i = 0; i < n; i++) {
                if (parse_node_object(js, toks, &idx, &nodes[i]) < 0)
                    goto fail;
            }
            continue;
        }

        /* Unknown top-level key: strict */
        goto fail;
    }

    if (version != 1)
        goto fail;

    if (flush) {
        /* You need to implement graph_flush(g) (Step 2 below) */
        /* graph_flush(g); */
    }

    /* Apply in 3 phases so requires can refer to nodes defined later in file */
    for (int i = 0; i < nodes_n; i++) {
        struct node *gn = graph_add_node(g, nodes[i].id, nodes[i].kind);
        if (!gn)
            goto fail;

        /* stash pointer for later phases */
        nodes[i].gn = gn;
    }
 
    for (int i = 0; i < nodes_n; i++) {
        for (int s = 0; s < nodes[i].signals_n; s++) {
            if (graph_add_signal(g, nodes[i].id, nodes[i].signals[s]) < 0)
                goto fail;
        }
    }

    for (int i = 0; i < nodes_n; i++) {
        for (int r = 0; r < nodes[i].requires_n; r++) {
            if (graph_add_require(g, nodes[i].id, nodes[i].requires[r]) < 0)
                goto fail;
        }
    }

    for (int i = 0; i < nodes_n; i++) {
        struct node *n = nodes[i].gn;

        n->auto_up = nodes[i].auto_up;
        n->enabled = nodes[i].enabled;

        /* Transfer feature ownership before freeing temporary nodes. */
        n->features = nodes[i].features;
        nodes[i].features = NULL;
    }

    /* Preparation, initial kernel sync and evaluation belong to lnmgrd. */

    for (int i = 0; i < nodes_n; i++)
        node_tmp_free(&nodes[i]);

    free(nodes);
    free(toks);
    free(js);
    return 0;

fail:
    for (int i = 0; i < nodes_n; i++)
        node_tmp_free(&nodes[i]);
        
    free(nodes);
    free(toks);
    free(js);
    errno = EINVAL;
    return -1;
}
/* Runtime input has to be a complete, well-shaped object before using the
 * existing config parser. jsmn deliberately accepts some malformed JSON;
 * check token boundaries and key/value relationships here. Keep the
 * startup file parser's existing permissive behavior unchanged.
 */
static void skip_space(const char **p)
{
    while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n')
        (*p)++;
}

static bool runtime_token(const char *js, const jsmntok_t *toks, int count,
                          int *i, const char **p, unsigned int depth)
{
    if (*i >= count || depth > 16)
        return false;
    const jsmntok_t *t = &toks[(*i)++];
    skip_space(p);
    if (t->type == JSMN_STRING) {
        if (*p != js + t->start - 1)
            return false;
        /* The shared parser copies strings verbatim, not JSON-unescaped. */
        for (const char *q = js + t->start; q < js + t->end; q++)
            if ((unsigned char)*q < 32 || *q == '\\')
                return false;
        *p = js + t->end + 1;
        return true;
    }
    if (*p != js + t->start)
        return false;
    if (t->type == JSMN_PRIMITIVE) {
        *p = js + t->end;
        return true; /* field parsers validate primitive values */
    }
    if (t->type != JSMN_OBJECT && t->type != JSMN_ARRAY)
        return false;
    (*p)++;
    int first_key = *i;
    for (int j = 0; j < t->size; j++) {
        skip_space(p);
        if (j && *(*p)++ != ',')
            return false;
        if (t->type == JSMN_OBJECT) {
            if (*i >= count || toks[*i].type != JSMN_STRING ||
                toks[*i].size != 1)
                return false;
            /* Reject duplicate keys before parsing can overwrite ownership. */
            for (int k = first_key; k < *i; ) {
                const jsmntok_t *key = &toks[k];
                if (key->end - key->start == toks[*i].end - toks[*i].start &&
                    !memcmp(js + key->start, js + toks[*i].start,
                            (size_t)(key->end - key->start)))
                    return false;
                k = tok_skip(toks, k + 1);
            }
            if (!runtime_token(js, toks, count, i, p, depth + 1))
                return false;
            skip_space(p);
            if (*(*p)++ != ':')
                return false;
        }
        if (!runtime_token(js, toks, count, i, p, depth + 1))
            return false;
    }
    skip_space(p);
    if (*p != js + t->end - 1)
        return false;
    (*p)++;
    return true;
}

/* Names must be usable as unquoted protocol arguments and JSON strings. */
static bool runtime_name(const char *s)
{
    if (!*s || strlen(s) > 63)
        return false;
    for (; *s; s++)
        if ((unsigned char)*s <= 32 || *s == '"' || *s == '\\' ||
            (unsigned char)*s >= 127)
            return false;
    return true;
}

static int config_update_node_json(struct graph *g, const char *js, bool replace)
{
    if (!g->prepared)
        return -EPERM;

    enum { TOKMAX = 2048 };
    jsmntok_t *toks = calloc(TOKMAX, sizeof(*toks));
    if (!toks)
        return -ENOMEM;

    struct node_tmp tmp = {0};
    jsmn_parser parser;
    jsmn_init(&parser);
    int count = jsmn_parse(&parser, js, strlen(js), toks, TOKMAX);
    int i = 0;
    const char *p = js;
    int ret = -EINVAL;
    if (count < 1 || toks[0].type != JSMN_OBJECT ||
        !runtime_token(js, toks, count, &i, &p, 0) || i != count)
        goto out;
    skip_space(&p);
    if (*p)
        goto out;

    i = 0;
    if (parse_node_object(js, toks, &i, &tmp) < 0 ||
        i != count || !runtime_name(tmp.id))
        goto out;
    struct node *old = graph_find_node(g, tmp.id);
    if (replace ? !old : !!old) {
        ret = replace ? -ESRCH : -EEXIST;
        goto out;
    }
    for (int r = 0; r < tmp.requires_n; r++) {
        if (!strcmp(tmp.id, tmp.requires[r]))
            goto out;
        if (!graph_find_node(g, tmp.requires[r])) {
            ret = -ENOENT;
            goto out;
        }
    }
    for (int j = 0; j < tmp.signals_n; j++)
        if (!runtime_name(tmp.signals[j]))
            goto out;

    /* Stage the candidate separately. A temporary lookup view lets the
     * existing require/signal helpers find the new node and dependencies. */
    struct graph staged = {0};
    struct node *n = graph_add_node(&staged, tmp.id, tmp.kind);
    if (!n) {
        ret = -ENOMEM;
        goto out;
    }
    n->enabled = tmp.enabled;
    n->auto_up = tmp.auto_up;
    n->features = tmp.features;
    tmp.features = NULL;

    n->next = g->nodes;
    for (int j = 0; j < tmp.signals_n; j++)
        if (graph_add_signal(&staged, n->id, tmp.signals[j]) < 0)
            goto rollback;
    for (int r = 0; r < tmp.requires_n; r++)
        if (graph_add_require(&staged, n->id, tmp.requires[r]) < 0)
            goto rollback;

    n->next = NULL;
    ret = graph_install_node(g, n, old);
    if (ret)
        goto rollback;
    goto out;

rollback:
    n->next = NULL;
    graph_del_node(&staged, tmp.id);
out:
    node_tmp_free(&tmp);
    free(toks);
    return ret;
}

int config_add_node_json(struct graph *g, const char *js)
{
    return config_update_node_json(g, js, false);
}

int config_replace_node_json(struct graph *g, const char *js)
{
    return config_update_node_json(g, js, true);
}
