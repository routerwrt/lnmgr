#pragma once

#include <stddef.h>
#include <stdint.h>

/* jsmn.h: declarations-only in headers */
#ifndef JSMN_HEADER
#define JSMN_HEADER
#include "json/jsmn.h"
#undef JSMN_HEADER
#else
#include "json/jsmn.h"
#endif

struct l2_vlan_tmp;

/* token helpers */
char *tok_strdup(const char *js, const jsmntok_t *t);
int   tok_bool(const char *js, const jsmntok_t *t, int *out);
int   tok_uint32(const char *js, const jsmntok_t *t, uint32_t *value);
int   tok_int(const char *js, const jsmntok_t *t, int *out);

void tok_strncpy(const char *js,
            const jsmntok_t *t,
            char *dst,
            size_t dstlen);

/* token navigation */
int tok_skip(const jsmntok_t *toks, int idx);

int jsoneq(const char *js, const jsmntok_t *t, const char *s);

struct l2_vlan *l2_vlan_from_tmp(struct l2_vlan_tmp *t);