#define JSMN_HEADER
#include "json/jsmn.h"

#include <errno.h>
#include <limits.h>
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
    int ret = -EINVAL;

    int count = a->size;
    int i = *idx + 1;

    for (int n = 0; n < count; n++) {
        const jsmntok_t *o = &toks[i];
        if (o->type != JSMN_OBJECT)
            goto fail;

        struct l2_vlan_tmp *v = calloc(1, sizeof(*v));
        if (!v) {
            ret = -ENOMEM;
            goto fail;
        }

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
    return ret;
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
        return -EINVAL;

    int n = a->size;
    char **arr = n ? calloc((size_t)n, sizeof(*arr)) : NULL;
    if (!arr && n)
        return -ENOMEM;

    int idx = *i + 1;
    int ret = -EINVAL;
    int k = 0;
    for (; k < n; k++) {
        if (toks[idx].type != JSMN_STRING)
            goto fail;
        arr[k] = tok_strdup(js, &toks[idx]);
        if (!arr[k]) {
            ret = -ENOMEM;
            goto fail;
        }
        idx = tok_skip(toks, idx);
    }

    *out = arr;
    *out_n = n;
    *i = idx;
 
    return 0;

fail:
    while (k)
        free(arr[--k]);
    free(arr);
    return ret;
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

/* Byte offsets are retained by jsmn. Count lines only on an error. */
static void config_position(const char *js, size_t offset,
                            size_t *line, size_t *col)
{
    *line = *col = 1;
    for (size_t i = 0; i < offset && js[i]; i++) {
        if (js[i] == '\n') {
            (*line)++;
            *col = 1;
        } else {
            (*col)++;
        }
    }
}

static void config_location(const char *path, const char *js, size_t offset)
{
    size_t line, col;
    config_position(js, offset, &line, &col);
    fprintf(stderr, "%s:%zu:%zu: ", path, line, col);
}

static int parse_node_object(const char *js,
                  const jsmntok_t *toks,
                  int *i,
                  struct node_tmp *out, const char *path)
{
    const jsmntok_t *o = &toks[*i];
    if (o->type != JSMN_OBJECT) {
        if (path) {
            config_location(path, js, o->start);
            fprintf(stderr, "expected node object\n");
        }
        return -EINVAL;
    }

    struct node_tmp n = {0};
    n.source_offset = o->start;
    n.enabled  = 0;
    n.auto_up  = 0;
    n.have_kind = 0;

    int pairs = o->size;
    int idx = *i + 1;
    const jsmntok_t *field = NULL;
    int ret = -EINVAL;

    for (int p = 0; p < pairs; p++) {

        const jsmntok_t *k = &toks[idx++];
        field = k;
        const jsmntok_t *v = &toks[idx];

        if (k->type != JSMN_STRING) {
            node_tmp_free(&n);
            return -EINVAL;
        }

        /* ---------- core fields ---------- */

        if (jsoneq(js, k, "id") == 0) {
            if (v->type != JSMN_STRING) goto fail;

            n.id = tok_strdup(js, v);
            if (!n.id) { ret = -ENOMEM; goto fail; }

            idx = tok_skip(toks, idx);
            continue;
        }

        if (jsoneq(js, k, "type") == 0) {
            if (v->type != JSMN_STRING) goto fail;

            char *ts = tok_strdup(js, v);
            if (!ts) { ret = -ENOMEM; goto fail; }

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
            int rc = parse_string_array(js, toks, &idx,
                                        &n.signals, &n.signals_n);
            if (rc < 0) {
                ret = rc;
                goto fail;
            }
            continue;
        }

        if (jsoneq(js, k, "requires") == 0) {
            int rc = parse_string_array(js, toks, &idx,
                                        &n.requires, &n.requires_n);
            if (rc < 0) {
                ret = rc;
                goto fail;
            }
            continue;
        }

        /* ---------- feature dispatch ---------- */

        int rc = parse_feature(js, toks, &idx, &n);
        if (rc < 0) {
            ret = rc;
            goto fail;
        }
    }

    /* ---------- required fields ---------- */

    field = NULL;
    if (!n.id || !n.have_kind)
        goto fail;

    *out = n;
    *i = idx;
    return 0;

fail:
    if (path) {
        config_location(path, js, field ? field->start - 1 : o->start);
        fprintf(stderr, "node '%s': ", n.id ? n.id : "(unknown)");
        if (ret == -ENOMEM)
            fprintf(stderr, "out of memory\n");
        else if (field)
            fprintf(stderr, "invalid field '%.*s'\n",
                    field->end - field->start, js + field->start);
        else
            fprintf(stderr, "missing id or type\n");
    }
    node_tmp_free(&n);
    return ret;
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
    /* jsmn uses signed int token offsets. */
    if (sz > INT_MAX) {
        fclose(f);
        errno = EFBIG;
        return -1;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return -1;
    }

    char *buf = malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        errno = ENOMEM;
        return -1;
    }

    size_t r = fread(buf, 1, (size_t)sz, f);
    int err = 0;
    if (r != (size_t)sz || fgetc(f) != EOF)
        err = EIO; /* file changed while being read */
    if (ferror(f))
        err = errno ? errno : EIO;
    if (fclose(f) == EOF && !err)
        err = errno;
    if (err) {
        free(buf);
        errno = err;
        return -1;
    }

    buf[sz] = '\0';
    *out = buf;
    *out_len = (size_t)sz;
    return 0;
}

static void skip_space(const char **p);
static bool config_token(const char *js, const jsmntok_t *toks, int count,
                         int *i, const char **p, unsigned int depth, bool strict);
static bool runtime_name(const char *s);

/* Unlike tok_skip(), this also works on partial parser output: use
 * completed token extents to skip nested values, never child counts. */
static int span_next(const jsmntok_t *toks, int count, int i)
{
    int end = toks[i].end;
    if (end < 0)
        return count;
    while (++i < count && toks[i].start >= 0 && toks[i].start < end)
        ;
    return i;
}

static bool spans_offset(const jsmntok_t *t, size_t offset)
{
    return t->start >= 0 && (size_t)t->start <= offset &&
           (t->end < 0 || offset < (size_t)t->end);
}

/* Find a containing node and its already-tokenized id, if available.
 * A broken document may have no identifiable node at the error position. */
static void syntax_node(const char *js, const jsmntok_t *toks, int count,
                        size_t offset)
{
    if (!count || toks[0].type != JSMN_OBJECT)
        return;
    for (int i = 1; i + 1 < count; ) {
        if (toks[i].type != JSMN_STRING || toks[i].start < 0)
            return;
        int value = i + 1;
        if (jsoneq(js, &toks[i], "nodes") == 0 &&
            toks[value].type == JSMN_ARRAY &&
            spans_offset(&toks[value], offset)) {
            int index = 0;
            for (int j = value + 1; j < count &&
                 (toks[value].end < 0 || toks[j].start < toks[value].end);
                 j = span_next(toks, count, j), index++) {
                if (toks[j].type != JSMN_OBJECT ||
                    !spans_offset(&toks[j], offset))
                    continue;
                fprintf(stderr, "nodes[%d]", index);
                for (int k = j + 1; k + 1 < count &&
                     (toks[j].end < 0 || toks[k].start < toks[j].end); ) {
                    if (toks[k].type != JSMN_STRING || toks[k].start < 0)
                        break;
                    if (jsoneq(js, &toks[k], "id") == 0 &&
                        toks[k + 1].type == JSMN_STRING &&
                        toks[k + 1].start >= 0 && toks[k + 1].end >= 0) {
                        fprintf(stderr, " (node '%.*s')",
                                toks[k + 1].end - toks[k + 1].start,
                                js + toks[k + 1].start);
                        break;
                    }
                    k = span_next(toks, count, k + 1);
                }
                fputs(": ", stderr);
                return;
            }
            return;
        }
        i = span_next(toks, count, value);
    }
}

/* Grow only as needed, retaining the existing v1 token limit. jsmn
 * resumes at the token that did not fit; partial tokens remain available
 * for file diagnostics. NULL means allocation failure, not invalid JSON. */
static jsmntok_t *config_parse_tokens(const char *js, size_t len,
                                     jsmn_parser *p, int *count)
{
    enum { TOKMAX = 2048 };
    unsigned cap = 64;
    jsmntok_t *toks = calloc(cap, sizeof(*toks));
    if (!toks)
        return NULL;
    jsmn_init(p);
    for (;;) {
        *count = jsmn_parse(p, js, len, toks, cap);
        if (*count != JSMN_ERROR_NOMEM || cap == TOKMAX)
            return toks;
        cap *= 2;
        jsmntok_t *next = realloc(toks, cap * sizeof(*toks));
        if (!next) {
            free(toks);
            return NULL;
        }
        toks = next;
    }
}

int config_load_file(struct graph *g, const char *path)
{
    char *js = NULL;
    size_t len = 0;

    if (read_whole_file(path, &js, &len) < 0) {
        fprintf(stderr, "%s: %s\n", path, strerror(errno));
        return -1;
    }

    jsmn_parser p;
    int ntok;
    jsmntok_t *toks = config_parse_tokens(js, len, &p, &ntok);
    if (!toks) {
        free(js);
        fprintf(stderr, "%s: out of memory\n", path);
        errno = ENOMEM;
        return -1;
    }

    int pos = 0;
    const char *end = js;
    const char *nul = memchr(js, 0, len);
    skip_space(&end);
    bool valid = ntok > 0 && toks[0].type == JSMN_OBJECT && !nul &&
                 config_token(js, toks, ntok, &pos, &end, 0, false) &&
                 pos == ntok;
    if (valid) {
        skip_space(&end);
        valid = !*end;
    }
    if (!valid) {
        size_t offset = nul ? (size_t)(nul - js) :
                        ntok < 0 ? p.pos : (size_t)(end - js);
        if (offset > len)
            offset = len;
        config_location(path, js, offset);
        syntax_node(js, toks, p.toknext, offset);
        fprintf(stderr, "%s", ntok == JSMN_ERROR_NOMEM ?
                "configuration exceeds JSON token limit" : "invalid JSON structure");
        if (ntok == JSMN_ERROR_PART) {
            fputs(" (incomplete JSON", stderr);
            if (offset == len) {
                for (int i = (int)p.toknext - 1; i >= 0; i--) {
                    if (toks[i].start < 0 || toks[i].end >= 0)
                        continue;
                    size_t line, col;
                    config_position(js, toks[i].start, &line, &col);
                    fprintf(stderr, "; unclosed '%c' at %zu:%zu",
                            js[toks[i].start], line, col);
                    break;
                }
            }
            fputc(')', stderr);
        }
        fputc('\n', stderr);
        free(toks);
        free(js);
        errno = EINVAL;
        return -1;
    }

    int version = -1;
    int flush = 0;

    /* First pass: parse top-level keys and collect node objects into tmps */
    struct node_tmp *nodes = NULL;
    int nodes_n = 0;
    bool have_nodes = false;
    int err = EINVAL;

    int pairs = toks[0].size;
    int idx = 1;

    for (int pidx = 0; pidx < pairs; pidx++) {
        const jsmntok_t *k = &toks[idx++];
        const jsmntok_t *v = &toks[idx];

        if (k->type != JSMN_STRING)
                goto fail;

        if (jsoneq(js, k, "version") == 0) {
            if (tok_int(js, v, &version) < 0) {
                config_location(path, js, k->start - 1);
                fprintf(stderr, "invalid version\n");
                goto fail;
            }
            idx = tok_skip(toks, idx);
            continue;
        }

        if (jsoneq(js, k, "flush") == 0) {
            if (tok_bool(js, v, &flush) < 0) {
                config_location(path, js, k->start - 1);
                fprintf(stderr, "invalid flush flag\n");
                goto fail;
            }
            idx = tok_skip(toks, idx);
            continue;
        }

        if (jsoneq(js, k, "nodes") == 0) {
            if (v->type != JSMN_ARRAY) {
                config_location(path, js, k->start - 1);
                fprintf(stderr, "nodes must be an array\n");
                goto fail;
            }
            have_nodes = true;
            int n = v->size;

            nodes = n ? calloc((size_t)n, sizeof(*nodes)) : NULL;
            if (!nodes && n) {
                err = ENOMEM;
                fprintf(stderr, "%s: out of memory\n", path);
                goto fail;
            }

            nodes_n = n;
            idx++; /* enter array */

            for (int i = 0; i < n; i++) {
                int rc = parse_node_object(js, toks, &idx, &nodes[i], path);
                if (rc < 0) {
                    err = -rc;
                    goto fail;
                }
            }
            continue;
        }

        /* Unknown top-level key: strict */
        config_location(path, js, k->start - 1);
        fprintf(stderr, "unknown top-level field '%.*s'\n",
                k->end - k->start, js + k->start);
        goto fail;
    }

    if (version != 1 || !have_nodes) {
        fprintf(stderr, "%s: expected version 1 and a nodes array\n", path);
        goto fail;
    }

    /* Startup loads into an empty graph; flush is only meaningful for ADD. */
    (void)flush;

    /* Apply in 3 phases so requires can refer to nodes defined later in file */
    for (int i = 0; i < nodes_n; i++) {
        if (!runtime_name(nodes[i].id) || graph_find_node(g, nodes[i].id)) {
            config_location(path, js, nodes[i].source_offset);
            fprintf(stderr, "node '%s': invalid or duplicate id\n", nodes[i].id);
            goto fail;
        }
        struct node *gn = graph_add_node(g, nodes[i].id, nodes[i].kind);
        if (!gn) {
            err = ENOMEM;
            fprintf(stderr, "%s: out of memory\n", path);
            goto fail;
        }

        /* stash pointer for later phases */
        nodes[i].gn = gn;
    }
 
    for (int i = 0; i < nodes_n; i++) {
        for (int s = 0; s < nodes[i].signals_n; s++) {
            int rc = runtime_name(nodes[i].signals[s]) ?
                graph_add_signal(g, nodes[i].id, nodes[i].signals[s]) : -EINVAL;
            if (rc < 0) {
                err = -rc;
                config_location(path, js, nodes[i].source_offset);
                fprintf(stderr, "node '%s': %s '%s'\n",
                        nodes[i].id,
                        rc == -ENOMEM ? "out of memory adding signal" : "invalid signal",
                        nodes[i].signals[s]);
                goto fail;
            }
        }
    }

    for (int i = 0; i < nodes_n; i++) {
        for (int r = 0; r < nodes[i].requires_n; r++) {
            int rc = graph_add_require(g, nodes[i].id, nodes[i].requires[r]);
            if (rc < 0) {
                err = -rc;
                config_location(path, js, nodes[i].source_offset);
                fprintf(stderr, "node '%s': cannot resolve requires '%s'%s\n",
                        nodes[i].id, nodes[i].requires[r],
                        rc == -ENOMEM ? ": out of memory" : "");
                goto fail;
            }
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
    errno = err;
    return -1;
}
/* Shared shape check before walking jsmn tokens. File input retains its
 * permissive omitted commas between array entries and accepts trailing
 * commas. Runtime commands require explicit separators. Reject duplicate
 * keys and unsupported escaped strings in both, before allocating intent.
 */
static void skip_space(const char **p)
{
    while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n')
        (*p)++;
}

static bool config_token(const char *js, const jsmntok_t *toks, int count,
                         int *i, const char **p, unsigned int depth, bool strict)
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
            if ((unsigned char)*q < 32 || *q == '\\') {
                *p = q;
                return false;
            }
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
        if (j) {
            if (**p == ',')
                (*p)++;
            else if (strict || t->type != JSMN_ARRAY)
                return false;
            skip_space(p);
        }
        const jsmntok_t *key_token = NULL;
        if (t->type == JSMN_OBJECT) {
            if (*i >= count || toks[*i].type != JSMN_STRING)
                return false;
            key_token = &toks[*i];
            /* Reject duplicate keys before parsing can overwrite ownership. */
            for (int k = first_key; k < *i; ) {
                const jsmntok_t *key = &toks[k];
                if (key->end - key->start == toks[*i].end - toks[*i].start &&
                    !memcmp(js + key->start, js + toks[*i].start,
                            (size_t)(key->end - key->start)))
                    return false;
                k = tok_skip(toks, k + 1);
            }
            if (!config_token(js, toks, count, i, p, depth + 1, strict))
                return false;
            skip_space(p);
            if (**p != ':')
                return false;
            (*p)++;
        }
        if (!config_token(js, toks, count, i, p, depth + 1, strict))
            return false;
        /* jsmn attaches extra tokens to the previous key after a missing
         * comma. Diagnose at the extra token, not at the previous key. */
        if (key_token && key_token->size != 1) {
            skip_space(p);
            return false;
        }
    }
    skip_space(p);
    if (!strict && t->size && **p == ',') {
        (*p)++;
        skip_space(p);
    }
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

/* ADD accepts either one node or the versioned SAVE/config envelope.
 * The strict JSON shape has already been checked by config_token().
 * A flush envelope validates against an empty graph, never live intent. */
static int config_add_nodes(struct graph *g, const char *js,
                            const jsmntok_t *toks, int count, bool *flushed)
{
    int first = 0, end = count, nodes_n = 1;
    int version = -1, array = -1, flush = 0, keys = 0;
    bool envelope = false;
    for (int i = 1; i < count; ) {
        const jsmntok_t *k = &toks[i++];
        if (!jsoneq(js, k, "version")) {
            envelope = true;
            keys++;
            if (tok_int(js, &toks[i], &version) < 0)
                return -EINVAL;
        } else if (!jsoneq(js, k, "nodes")) {
            envelope = true;
            array = i;
            keys++;
        } else if (!jsoneq(js, k, "flush")) {
            envelope = true;
            keys++;
            if (tok_bool(js, &toks[i], &flush) < 0)
                return -EINVAL;
        }
        i = tok_skip(toks, i);
    }
    if (envelope) {
        if (toks[0].size != keys || version != 1 || array < 0 ||
            toks[array].type != JSMN_ARRAY || (!flush && !toks[array].size))
            return -EINVAL;
        first = array + 1;
        end = tok_skip(toks, array);
        nodes_n = toks[array].size;
    }

    struct node_tmp *nodes = nodes_n ? calloc((size_t)nodes_n, sizeof(*nodes)) : NULL;
    struct graph *staged = graph_create();
    struct graph empty = { .prepared = true };
    struct graph *target = flush ? &empty : g;
    struct node *tail = NULL;
    int ret = -ENOMEM;
    if ((nodes_n && !nodes) || !staged)
        goto out;

    /* Parse and create all detached nodes before resolving references. */
    int pos = first;
    for (int i = 0; i < nodes_n; i++) {
        struct node_tmp *tmp = &nodes[i];
        ret = parse_node_object(js, toks, &pos, tmp, NULL);
        if (ret < 0)
            goto out;
        ret = -EINVAL;
        if (!runtime_name(tmp->id))
            goto out;
        if (graph_find_node(target, tmp->id) || graph_find_node(staged, tmp->id)) {
            ret = -EEXIST;
            goto out;
        }
        struct node *n = graph_add_node(staged, tmp->id, tmp->kind);
        if (!n) {
            ret = -ENOMEM;
            goto out;
        }
        if (!tail)
            tail = n;
        tmp->gn = n;
        n->enabled = tmp->enabled;
        n->auto_up = tmp->auto_up;
        n->features = tmp->features;
        tmp->features = NULL;
    }
    ret = -EINVAL;
    if (pos != end)
        goto out;

    /* Borrow the existing list for lookup only. No live next pointer,
     * reverse edge, observation or activation latch is changed. */
    if (tail)
        tail->next = target->nodes;
    for (int i = 0; i < nodes_n; i++) {
        struct node_tmp *tmp = &nodes[i];
        for (int j = 0; j < tmp->signals_n; j++) {
            int rc = runtime_name(tmp->signals[j]) ?
                graph_add_signal(staged, tmp->id, tmp->signals[j]) : -EINVAL;
            if (rc < 0) {
                ret = rc;
                goto out;
            }
        }
        for (int j = 0; j < tmp->requires_n; j++) {
            if (!graph_find_node(staged, tmp->requires[j])) {
                ret = -ENOENT;
                goto out;
            }
            if (graph_add_require(staged, tmp->id, tmp->requires[j]) < 0) {
                ret = -ENOMEM;
                goto out;
            }
        }
    }

    ret = graph_install_nodes(target, staged->nodes);
    if (!ret) {
        staged->nodes = NULL; /* ownership transferred */
        tail = NULL;
        if (flush) {
            /* No fallible operation between validation and graph commit. */
            graph_flush(g);
            *g = empty;
            if (flushed)
                *flushed = true;
        }
    }
out:
    if (tail)
        tail->next = NULL; /* never free the borrowed live graph */
    if (staged)
        graph_destroy(staged);
    if (nodes) {
        for (int i = 0; i < nodes_n; i++)
            node_tmp_free(&nodes[i]);
        free(nodes);
    }
    return ret;
}

static int config_update_node_json(struct graph *g, const char *js, bool replace,
                                   bool *flushed)
{
    if (flushed)
        *flushed = false;
    if (!g->prepared)
        return -EPERM;

    jsmn_parser parser;
    int count;
    jsmntok_t *toks = config_parse_tokens(js, strlen(js), &parser, &count);
    if (!toks)
        return -ENOMEM;

    struct node_tmp tmp = {0};
    int i = 0;
    const char *p = js;
    int ret = -EINVAL;
    if (count < 1 || toks[0].type != JSMN_OBJECT ||
        !config_token(js, toks, count, &i, &p, 0, true) || i != count)
        goto out;
    skip_space(&p);
    if (*p)
        goto out;

    if (!replace) {
        ret = config_add_nodes(g, js, toks, count, flushed);
        goto out;
    }

    i = 0;
    ret = parse_node_object(js, toks, &i, &tmp, NULL);
    if (ret < 0)
        goto out;
    ret = -EINVAL;
    if (i != count || !runtime_name(tmp.id))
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
    for (int j = 0; j < tmp.signals_n; j++) {
        ret = graph_add_signal(&staged, n->id, tmp.signals[j]);
        if (ret < 0)
            goto rollback;
    }
    for (int r = 0; r < tmp.requires_n; r++) {
        ret = graph_add_require(&staged, n->id, tmp.requires[r]);
        if (ret < 0)
            goto rollback;
    }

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
    return config_update_node_json(g, js, false, NULL);
}

int config_add_node_json_report(struct graph *g, const char *js, bool *flushed)
{
    return config_update_node_json(g, js, false, flushed);
}

int config_replace_node_json(struct graph *g, const char *js)
{
    return config_update_node_json(g, js, true, NULL);
}
