#ifndef LNMGR_PROTOCOL_H
#define LNMGR_PROTOCOL_H

#include <string.h>
#include <stdint.h>

/* Maximum request line, excluding the terminating newline. */
#define LNMGR_COMMAND_MAX 16384
#define LNMGR_SIGNAL_REPLY "{ \"type\": \"signal\", \"node\": \"%s\", \"signal\": \"%s\", \"value\": %s, \"changed\": %s }\n"
#define LNMGR_ADD_OK "{ \"type\": \"add\", \"result\": \"ok\" }\n"
#define LNMGR_REPLACE_OK "{ \"type\": \"replace\", \"result\": \"ok\" }\n"
#define LNMGR_FLUSH_OK "{ \"type\": \"flush\", \"result\": \"ok\" }\n"
#define LNMGR_DELETE_OK "{ \"type\": \"delete\", \"result\": \"ok\" }\n"

#define LNMGR_WAIT_OK "{ \"type\": \"wait\", \"result\": \"ok\" }\n"
#define LNMGR_WAIT_TIMEOUT "{ \"type\": \"wait\", \"result\": \"timeout\" }\n"
#define LNMGR_WAIT_TIMEOUT_EXIT 124

/* Decimal whole seconds, including zero; reject signs and overflow. */
static inline int lnmgr_wait_seconds(const char *text, uint32_t *seconds)
{
    uint32_t value = 0;
    if (!*text)
        return 0;
    for (; *text; text++) {
        if (*text < '0' || *text > '9')
            return 0;
        unsigned int digit = (unsigned int)(*text - '0');
        if (value > (UINT32_MAX - digit) / 10u)
            return 0;
        value = value * 10u + digit;
    }
    *seconds = value;
    return 1;
}

/* A protocol token that is also safe to emit verbatim in a JSON string. */
static inline int lnmgr_valid_name(const char *name)
{
    unsigned int len = 0;
    for (; *name; name++, len++)
        if (len >= 63 || (unsigned char)*name <= 32 ||
            (unsigned char)*name >= 127 || *name == '"' || *name == '\\')
            return 0;
    return len != 0;
}

/* Translate the three command keywords into their JSON representation. */
static inline const char *lnmgr_signal_value(const char *arg)
{
    if (!strcmp(arg, "true") || !strcmp(arg, "false"))
        return arg;
    if (!strcmp(arg, "unset"))
        return "null";
    return NULL;
}

#endif
