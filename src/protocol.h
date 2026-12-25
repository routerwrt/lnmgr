#ifndef LNMGR_PROTOCOL_H
#define LNMGR_PROTOCOL_H

/* Maximum request line, excluding the terminating newline. */
#define LNMGR_COMMAND_MAX 16384
#define LNMGR_ADD_OK "{ \"type\": \"add\", \"result\": \"ok\" }\n"
#define LNMGR_REPLACE_OK "{ \"type\": \"replace\", \"result\": \"ok\" }\n"
#define LNMGR_DELETE_OK "{ \"type\": \"delete\", \"result\": \"ok\" }\n"

#endif
