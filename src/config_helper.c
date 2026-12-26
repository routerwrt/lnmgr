#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>

#include "config.h"
#include "config_helper.h"
#include "json/jsmn.h"

int jsoneq(const char *js, const jsmntok_t *t, const char *s)
{
    size_t n = (size_t)(t->end - t->start);
    return (t->type == JSMN_STRING &&
            strlen(s) == n &&
            strncmp(js + t->start, s, n) == 0) ? 0 : -1;
}

void tok_strncpy(const char *js,
            const jsmntok_t *t,
            char *dst,
            size_t dstlen)
{
    size_t n;

    if (dstlen == 0)
        return;

    n = (size_t)(t->end - t->start);
    if (n >= dstlen)
        n = dstlen - 1;

    memcpy(dst, js + t->start, n);
    dst[n] = '\0';
}

char *tok_strdup(const char *js, const jsmntok_t *t)
{
    size_t n = (size_t)(t->end - t->start);
    char *s = calloc(1, n + 1);
    if (!s)
        return NULL;

    memcpy(s, js + t->start, n);
    s[n] = '\0';
    return s;
}

int tok_int(const char *js, const jsmntok_t *t, int *out)
{
    if (t->type != JSMN_PRIMITIVE)
        return -1;

    char *tmp = tok_strdup(js, t);
    if (!tmp)
        return -1;

    char *end = NULL;
    errno = 0;
    long v = strtol(tmp, &end, 10);
    int ok = !errno && end != tmp && *end == '\0' &&
             v >= INT_MIN && v <= INT_MAX;
    free(tmp);
    if (!ok)
        return -1;
    *out = (int)v;
    return 0;
}

int tok_bool(const char *js, const jsmntok_t *t, int *out)
{
    if (t->type != JSMN_PRIMITIVE)
        return -1;
    int n = t->end - t->start;
    const char *p = js + t->start;
    if (n == 4 && strncmp(p, "true", 4) == 0) {
        *out = 1;
        return 0;
    }
    if (n == 5 && strncmp(p, "false", 5) == 0) {
        *out = 0;
        return 0;
    }
    return -1;
}

/* Skip a token (and all its children) and return next index */
int tok_skip(const jsmntok_t *toks, int i)
{
    int j = i;
    switch (toks[j].type) {
    case JSMN_PRIMITIVE:
    case JSMN_STRING:
        return j + 1;
    case JSMN_ARRAY: {
        int count = toks[j].size;
        j++;
        for (int k = 0; k < count; k++)
            j = tok_skip(toks, j);
        return j;
    }
    case JSMN_OBJECT: {
        int count = toks[j].size; /* number of key/value pairs */
        j++;
        for (int k = 0; k < count; k++) {
            j = tok_skip(toks, j); /* key */
            j = tok_skip(toks, j); /* value */
        }
        return j;
    }
    default:
        return j + 1;
    }
}

struct l2_vlan *l2_vlan_from_tmp(struct l2_vlan_tmp *t)
{
    struct l2_vlan *head = NULL;

    for (; t; t = t->next) {
        struct l2_vlan *v = calloc(1, sizeof(*v));
        if (!v) {
            while (head) {
                v = head;
                head = head->next;
                free(v);
            }
            return NULL;
        }

        v->vid      = t->vid;
        v->untagged = t->untagged;
        v->pvid   = t->pvid;

        v->next = head;
        head = v;
    }

    return head;
}
int tok_uint32(const char *js, const jsmntok_t *t, uint32_t *value)
{
    uint32_t v = 0;
    if (t->type != JSMN_PRIMITIVE || t->start >= t->end)
        return -EINVAL;
    for (int i = t->start; i < t->end; i++) {
        unsigned int d = (unsigned int)(js[i] - '0');
        if (d > 9 || v > (UINT32_MAX - d) / 10u)
            return -EINVAL;
        v = v * 10u + d;
    }
    *value = v;
    return 0;
}
