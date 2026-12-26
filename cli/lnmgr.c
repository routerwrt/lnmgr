#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>

#include "protocol.h"

#define LNMGR_SOCKET_PATH "/run/lnmgr.sock"

static int connect_socket(void)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, LNMGR_SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }

    return fd;
}

static int write_all(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, buf, len);
        if (n <= 0)
            return -1;
        buf += n;
        len -= n;
    }
    return 0;
}

static int send_command(int fd, const char *cmd)
{
    size_t len = strlen(cmd);
    if (write_all(fd, cmd, len) < 0)
        return -1;
    if (write_all(fd, "\n", 1) < 0)
        return -1;
    return 0;
}

static void read_and_print_stream(int fd)
{
    char buf[4096];
    ssize_t n;

    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        fwrite(buf, 1, n, stdout);

        /* optional: flush for interactive use */
        fflush(stdout);
    }
}

/* Read exactly one newline-terminated protocol message */
static void read_one_message(int fd, bool print)
{
    char buf[4096];
    ssize_t n;

    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        if (print)
            fwrite(buf, 1, n, stdout);

        if (buf[n - 1] == '\n')
            break;
    }
}

/* Require a complete matching acknowledgement. EOF is never success. */
static int read_result(int fd, const char *expected,
                       const char *alternate, bool print)
{
    char buf[256];
    size_t i = 0;
    while (i + 1 < sizeof(buf)) {
        ssize_t n = read(fd, buf + i, 1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        if (buf[i++] == '\n') {
            buf[i] = '\0';
            if (!strcmp(buf, expected) || (alternate && !strcmp(buf, alternate))) {
                if (print)
                    fputs(buf, stdout);
                return 0;
            }
            fprintf(stderr, "lnmgr: %s", buf);
            return 1;
        }
    }

    fprintf(stderr, "lnmgr: command ended without success\n");
    return 1;
}

static bool valid_arg(const char *arg)
{
    if (!*arg)
        return false;
    for (; *arg; arg++)
        if (isspace((unsigned char)*arg))
            return false;
    return true;
}

/* Reuse the daemon's exact parser and graph preparation without starting
 * a daemon or loading a second copy of the validation code into the CLI.
 * A sibling executable supports in-tree builds; the installed daemon
 * lives in /usr/sbin, which is not necessarily on a user's PATH. */
static int check_config(const char *config)
{
    char path[PATH_MAX];
    ssize_t len = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (len >= 0 && (size_t)len < sizeof(path) - 1) {
        path[len] = '\0';
        char *base = strrchr(path, '/');
        if (base && (size_t)(base - path) + sizeof("/lnmgrd") <= sizeof(path)) {
            strcpy(base, "/lnmgrd");
            execl(path, "lnmgrd", "--check", config, (char *)NULL);
            if (errno != ENOENT)
                goto fail;
        }
    }
    execl("/usr/sbin/lnmgrd", "lnmgrd", "--check", config, (char *)NULL);
    if (errno == ENOENT)
        execlp("lnmgrd", "lnmgrd", "--check", config, (char *)NULL);
fail:
    perror("lnmgr: execute lnmgrd --check");
    return 1;
}

static void usage(const char *argv0)
{
    fprintf(stderr,
        "usage:\n"
        "  %s status [node]\n"
        "  %s dump\n"
        "  %s save\n"
        "  %s watch [node]\n"
        "  %s wait <node> [condition]\n"
        "  %s add '{JSON node}'\n"
        "  %s delete <node>\n"
        "  %s replace '{JSON node}'\n"
        "  %s signal <node> <signal> <true|false|unset>\n"
        "  %s check <config.json>\n",
        argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0);
}

int main(int argc, char **argv)
{
    bool want_watch = false;
    bool want_wait = false;
    bool show_hello = false;
    char cmd[256];
    char *large_cmd = NULL;
    const char *expected = NULL, *alternate = NULL;
    char signal_reply[256], signal_unchanged[256];

    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }

    /* Offline command: never connect to the running daemon. */
    if (!strcmp(argv[1], "check")) {
        if (argc == 3)
            return check_config(argv[2]);
        usage(argv[0]);
        return 1;
    }

    /* -------- command parsing -------- */

    if (strcmp(argv[1], "status") == 0) {
        if (argc == 2) {
            snprintf(cmd, sizeof(cmd), "STATUS");
        } else if (argc == 3) {
            snprintf(cmd, sizeof(cmd), "STATUS %s", argv[2]);
        } else {
            usage(argv[0]);
            return 1;
        }

    } else if (strcmp(argv[1], "dump") == 0) {
        if (argc != 2) {
            usage(argv[0]);
            return 1;
        }
        show_hello = true;
        snprintf(cmd, sizeof(cmd), "DUMP");

    } else if (strcmp(argv[1], "save") == 0) {
        if (argc != 2) {
            usage(argv[0]);
            return 1;
        }
        snprintf(cmd, sizeof(cmd), "SAVE");

    } else if (strcmp(argv[1], "watch") == 0) {
        if (argc == 2) {
            snprintf(cmd, sizeof(cmd), "SUBSCRIBE");
        } else if (argc == 3 && valid_arg(argv[2]) && strlen(argv[2]) <= 63) {
            snprintf(cmd, sizeof(cmd), "SUBSCRIBE %s", argv[2]);
        } else {
            usage(argv[0]);
            return 1;
        }
        want_watch = true;

    } else if (strcmp(argv[1], "wait") == 0) {
        if ((argc != 3 && argc != 4) || !valid_arg(argv[2]) ||
            (argc == 4 && !valid_arg(argv[3]))) {
            usage(argv[0]);
            return 1;
        }
        int len = snprintf(cmd, sizeof(cmd), "WAIT %s %s", argv[2],
                           argc == 4 ? argv[3] : "up");
        if (len < 0 || len >= (int)sizeof(cmd)) {
            fprintf(stderr, "lnmgr: wait arguments too long\n");
            return 1;
        }
        want_wait = true;

    } else if (!strcmp(argv[1], "add") || !strcmp(argv[1], "replace")) {
        bool replace = !strcmp(argv[1], "replace");
        const char *verb = replace ? "REPLACE " : "ADD ";
        size_t prefix = strlen(verb);
        if (argc != 3 || strlen(argv[2]) > LNMGR_COMMAND_MAX - prefix) {
            usage(argv[0]);
            return 1;
        }
        large_cmd = malloc(strlen(argv[2]) + prefix + 1);
        if (!large_cmd) {
            perror("lnmgr: malloc");
            return 1;
        }
        strcpy(large_cmd, verb);
        strcpy(large_cmd + prefix, argv[2]);
        /* Accept pretty-printed JSON in a single quoted shell argument. */
        bool quoted = false, escaped = false;
        for (char *p = large_cmd + prefix; *p; p++) {
            if (*p == '\n' || *p == '\r') {
                if (quoted) {
                    free(large_cmd);
                    fprintf(stderr, "lnmgr: newline inside JSON string\n");
                    return 1;
                }
                *p = ' ';
            }
            if (escaped)
                escaped = false;
            else if (*p == '\\' && quoted)
                escaped = true;
            else if (*p == '"')
                quoted = !quoted;
        }
        expected = replace ? LNMGR_REPLACE_OK : LNMGR_ADD_OK;

    } else if (!strcmp(argv[1], "signal")) {
        if (argc != 5 || !lnmgr_valid_name(argv[2]) ||
            !lnmgr_valid_name(argv[3]) ||
            !lnmgr_signal_value(argv[4])) {
            usage(argv[0]);
            return 1;
        }
        snprintf(cmd, sizeof(cmd), "SIGNAL %s %s %s", argv[2], argv[3], argv[4]);
        const char *value = lnmgr_signal_value(argv[4]);
        snprintf(signal_reply, sizeof(signal_reply), LNMGR_SIGNAL_REPLY,
                 argv[2], argv[3], value, "true");
        snprintf(signal_unchanged, sizeof(signal_unchanged), LNMGR_SIGNAL_REPLY,
                 argv[2], argv[3], value, "false");
        expected = signal_reply;
        alternate = signal_unchanged;

    } else if (strcmp(argv[1], "delete") == 0) {
        if (argc != 3 || !valid_arg(argv[2]) ||
            strlen(argv[2]) > sizeof(cmd) - 8) {
            usage(argv[0]);
            return 1;
        }
        snprintf(cmd, sizeof(cmd), "DELETE %s", argv[2]);
        expected = LNMGR_DELETE_OK;

    } else {
        usage(argv[0]);
        return 1;
    }

    /* -------- connect -------- */

    int fd = connect_socket();
    if (fd < 0) {
        perror("lnmgr: connect");
        free(large_cmd);
        return 1;
    }

    /* -------- protocol handshake -------- */

    if (write(fd, "HELLO\n", 6) != 6) {
        perror("lnmgr: write HELLO");
        free(large_cmd);
        close(fd);
        return 1;
    }

    /* read HELLO reply */
    read_one_message(fd, show_hello);

    /* -------- send command -------- */

    const char *request = large_cmd ? large_cmd : cmd;
    if (!want_wait && !expected)
        fprintf(stderr, "sending command: %s\n", request);

    int sent = send_command(fd, request);
    free(large_cmd);
    if (sent < 0) {
        perror("lnmgr: send command");
        close(fd);
        return 1;
    }

    /* -------- response handling -------- */

    if (want_wait || expected) {
        int result = read_result(fd, expected ? expected :
                                 "{ \"type\": \"wait\", \"result\": \"ok\" }\n",
                                 alternate, expected != NULL);
        close(fd);
        return result;
    }

    if (want_watch) {
        /*
         * SUBSCRIBE semantics:
         *  - initial snapshot
         *  - then infinite event stream
         *  - only exits on error / EOF
         */
        read_and_print_stream(fd);
        close(fd);
        return 0;
    }

    /* one-shot commands */
    read_one_message(fd, true);
    close(fd);
    return 0;
}