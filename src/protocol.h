#ifndef LNMGR_PROTOCOL_H
#define LNMGR_PROTOCOL_H

#include <string.h>

/* Maximum request line, excluding the terminating newline. */
#define LNMGR_COMMAND_MAX 16384
#define LNMGR_SIGNAL_REPLY "{ \"type\": \"signal\", \"node\": \"%s\", \"signal\": \"%s\", \"value\": %s, \"changed\": %s }\n"
#define LNMGR_ADD_OK "{ \"type\": \"add\", \"result\": \"ok\" }\n"
#define LNMGR_REPLACE_OK "{ \"type\": \"replace\", \"result\": \"ok\" }\n"
#define LNMGR_DELETE_OK "{ \"type\": \"delete\", \"result\": \"ok\" }\n"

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
