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
#include <inttypes.h>

#include "protocol.h"

#define LNMGR_SOCKET_PATH "/run/lnmgr.sock"

static int connect_socket(void)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, LNMGR_SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }

    return fd;
}

static int write_all(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            if (!n)
                errno = EIO;
            return -1;
        }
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

/* Keep unread bytes across protocol frames. Grow only for a long JSON
 * line: a graph snapshot or SAVE can be much larger than a command. */
struct line_reader {
    int fd;
    char *buf;
    size_t len, cap, consumed;
};

static ssize_t next_line(struct line_reader *r)
{
    size_t scanned = 0;
    if (r->consumed) {
        r->len -= r->consumed;
        memmove(r->buf, r->buf + r->consumed, r->len);
        r->consumed = 0;
    }
    for (;;) {
        char *nl = r->len > scanned ?
                   memchr(r->buf + scanned, '\n', r->len - scanned) : NULL;
        if (nl) {
            r->consumed = (size_t)(nl - r->buf) + 1;
            return (ssize_t)r->consumed;
        }
        scanned = r->len;
        if (r->len == r->cap) {
            if (r->cap > (size_t)SSIZE_MAX / 2) {
                errno = EMSGSIZE;
                return -1;
            }
            size_t cap = r->cap ? r->cap * 2 : 4096;
            char *buf = realloc(r->buf, cap);
            if (!buf)
                return -1;
            r->buf = buf;
            r->cap = cap;
        }
        ssize_t n = read(r->fd, r->buf + r->len, r->cap - r->len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return -1;
        if (!n) {
            if (!r->len)
                return 0;
            errno = EPROTO;
            return -1;
        }
        r->len += (size_t)n;
    }
}

static bool frame_is(const struct line_reader *r, const char *s)
{
    return s && strlen(s) == r->consumed &&
           !memcmp(r->buf, s, r->consumed);
}

static bool frame_has_error(const struct line_reader *r)
{
    /* The daemon's error response is a top-level object with error first. */
    size_t i = 0;
    while (i < r->consumed && isspace((unsigned char)r->buf[i]))
        i++;
    if (i == r->consumed || r->buf[i++] != '{')
        return false;
    while (i < r->consumed && isspace((unsigned char)r->buf[i]))
        i++;
    return r->consumed - i >= 7 && !memcmp(r->buf + i, "\"error\"", 7);
}

static bool print_frame(const struct line_reader *r)
{
    if (fwrite(r->buf, 1, r->consumed, stdout) != r->consumed ||
        fflush(stdout) == EOF) {
        perror("lnmgr: stdout");
        return false;
    }
    return true;
}

static int read_frames(struct line_reader *r, bool print, bool stream)
{
    bool seen = false;
    for (;;) {
        ssize_t n = next_line(r);
        if (n <= 0) {
            if (!n && stream && seen)
                return 0;
            if (n < 0)
                perror("lnmgr: response");
            else
                fprintf(stderr, "lnmgr: missing response\n");
            return 1;
        }
        if (frame_has_error(r)) {
            if (print)
                (void)print_frame(r);
            else {
                fprintf(stderr, "lnmgr: ");
                fwrite(r->buf, 1, (size_t)n, stderr);
            }
            return 1;
        }
        if (print && !print_frame(r))
            return 1;
        if (!stream)
            return 0;
        seen = true;
    }
}

/* Require a complete matching acknowledgement. EOF is never success. */
static int read_result(struct line_reader *r, const char *expected,
                       const char *alternate, bool print, bool timed_wait)
{
    ssize_t n = next_line(r);
    if (n > 0) {
        if (frame_is(r, expected) || frame_is(r, alternate))
            return print && !print_frame(r) ? 1 : 0;
        if (timed_wait && frame_is(r, LNMGR_WAIT_TIMEOUT)) {
            fprintf(stderr, "lnmgr: wait timed out\n");
            return LNMGR_WAIT_TIMEOUT_EXIT;
        }
        fprintf(stderr, "lnmgr: ");
        fwrite(r->buf, 1, (size_t)n, stderr);
    } else {
        fprintf(stderr, "lnmgr: command ended without success\n");
    }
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

/* A file may contain a JSON node or a topology fragment. Bound the raw input by the
 * existing command limit before connecting to the daemon. */
static char *read_add_file(const char *path, const char *verb)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return NULL;
    }

    size_t prefix = strlen(verb);
    size_t limit = LNMGR_COMMAND_MAX - prefix;
    char *command = malloc(LNMGR_COMMAND_MAX + 1);
    if (!command) {
        perror("lnmgr: malloc");
        fclose(f);
        return NULL;
    }
    memcpy(command, verb, prefix);
    size_t n = fread(command + prefix, 1, limit + 1, f);
    bool failed = ferror(f);
    if (failed)
        perror(path);
    fclose(f);

    if (failed || n > limit || !n || memchr(command + prefix, '\0', n)) {
        if (!failed)
            fprintf(stderr, "lnmgr: %s: %s\n", path,
                    n > limit ? "JSON input exceeds command limit" :
                    !n ? "empty JSON file" : "NUL in JSON file");
        free(command);
        return NULL;
    }
    command[prefix + n] = '\0';
    return command;
}

static void usage(const char *argv0)
{
    fprintf(stderr,
        "usage:\n"
        "  %s status [node]\n"
        "  %s stats [node]\n"
        "  %s dump\n"
        "  %s save\n"
        "  %s watch [node]\n"
        "  %s wait <node> [condition] [--timeout SECONDS]\n"
        "  %s add '{JSON node}' | -f <file.json>\n"
        "  %s delete <node>\n"
        "  %s flush\n"
        "  %s replace '{JSON node}'\n"
        "  %s signal <node> <signal> <true|false|unset>\n"
        "  %s check <config.json>\n",
        argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0);
}

int main(int argc, char **argv)
{
    bool want_watch = false;
    bool want_wait = false;
    bool timed_wait = false;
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

    } else if (!strcmp(argv[1], "stats")) {
        if (argc == 2)
            snprintf(cmd, sizeof(cmd), "STATS");
        else if (argc == 3 && lnmgr_valid_name(argv[2]))
            snprintf(cmd, sizeof(cmd), "STATS %s", argv[2]);
        else {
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
        if (argc < 3 || !valid_arg(argv[2])) {
            usage(argv[0]);
            return 1;
        }
        const char *condition = "up";
        uint32_t seconds = 0;
        int arg = 3;
        if (arg < argc && strcmp(argv[arg], "--timeout")) {
            if (!valid_arg(argv[arg])) {
                usage(argv[0]);
                return 1;
            }
            condition = argv[arg++];
        }
        if (arg < argc) {
            if (argc - arg != 2 || strcmp(argv[arg], "--timeout") ||
                !lnmgr_wait_seconds(argv[arg + 1], &seconds)) {
                usage(argv[0]);
                return 1;
            }
            timed_wait = true;
        }
        int len = timed_wait ?
            snprintf(cmd, sizeof(cmd), "WAIT %s %s --timeout %" PRIu32,
                     argv[2], condition, seconds) :
            snprintf(cmd, sizeof(cmd), "WAIT %s %s", argv[2], condition);
        if (len < 0 || len >= (int)sizeof(cmd)) {
            fprintf(stderr, "lnmgr: wait arguments too long\n");
            return 1;
        }
        want_wait = true;

    } else if (!strcmp(argv[1], "add") || !strcmp(argv[1], "replace")) {
        bool replace = !strcmp(argv[1], "replace");
        const char *verb = replace ? "REPLACE " : "ADD ";
        size_t prefix = strlen(verb);
        if (!replace && argc == 4 && !strcmp(argv[2], "-f")) {
            large_cmd = read_add_file(argv[3], verb);
            if (!large_cmd)
                return 1;
        } else {
            if (argc != 3 || !strcmp(argv[2], "-f") ||
                strlen(argv[2]) > LNMGR_COMMAND_MAX - prefix) {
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
        }
        /* Accept pretty-printed JSON from an argument or file. */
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

    } else if (!strcmp(argv[1], "flush")) {
        if (argc != 2) {
            usage(argv[0]);
            return 1;
        }
        strcpy(cmd, "FLUSH");
        expected = LNMGR_FLUSH_OK;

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

    struct line_reader lr = { .fd = fd };
    int result = 1;

    /* Handshake and command replies share the same stream reader. */
    if (send_command(fd, "HELLO") < 0) {
        perror("lnmgr: write HELLO");
        goto out;
    }
    if (read_frames(&lr, show_hello, false))
        goto out;

    const char *request = large_cmd ? large_cmd : cmd;
    if (send_command(fd, request) < 0) {
        perror("lnmgr: send command");
        goto out;
    }

    if (want_wait || expected)
        result = read_result(&lr, expected ? expected :
                             LNMGR_WAIT_OK,
                             alternate, expected != NULL, timed_wait);
    else
        result = read_frames(&lr, true, want_watch);

out:
    free(large_cmd);
    free(lr.buf);
    close(fd);
    return result;
}
