#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "graph.h"
#include "socket.h"

static const char ok[] = "{ \"type\": \"wait\", \"result\": \"ok\" }\n";

static int request(struct graph *g, const char *cmd, int result)
{
    int fd[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    assert(write(fd[0], cmd, strlen(cmd)) == (ssize_t)strlen(cmd));
    /* One request only; WAIT must survive a client write-half-close. */
    assert(shutdown(fd[0], SHUT_WR) == 0);
    assert(socket_handle_client(fd[1], g) == result);
    if (result != SOCKET_KEEP)
        close(fd[1]);
    return fd[0];
}

static void expect(int fd, const char *reply)
{
    char buf[1024];
    size_t i = 0;
    ssize_t n;
    while ((n = read(fd, buf + i, sizeof(buf) - i - 1)) > 0) {
        i += n;
        assert(i < sizeof(buf) - 1);
    }
    assert(n == 0);
    buf[i] = '\0';
    assert(strcmp(buf, reply) == 0);
    close(fd);
}

static void expect_pending(int fd)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    assert(poll(&pfd, 1, 0) == 0);
}

static void expect_line_contains(int fd, const char *part)
{
    char buf[1024];
    size_t i = 0;
    do {
        assert(i < sizeof(buf) - 1);
        assert(read(fd, &buf[i], 1) == 1);
    } while (buf[i++] != '\n');
    buf[i] = 0;
    assert(strstr(buf, part));
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    struct graph *g = graph_create();
    assert(g);
    struct node *wan = graph_add_node(g, "wan", KIND_LINK_ETHERNET);
    assert(wan);
    wan->enabled = true;
    wan->state = NODE_INACTIVE;

    int up = request(g, "WAIT wan\n", SOCKET_KEEP);
    expect_pending(up);
    expect(request(g, "STATUS\n", SOCKET_CLOSE),
           "{ \"type\": \"status\", \"nodes\": [{ \"id\": \"wan\", \"state\": \"waiting\", \"code\": \"signal\" }] }\n");

    wan->present = true;
    int present = request(g, "WAIT wan present\n", SOCKET_KEEP);
    expect_pending(present);
    wan->kernel_present = true;
    socket_notify_subscribers(g, true);
    expect(present, ok);
    expect_pending(up);

    int activated = request(g, "WAIT wan activated\n", SOCKET_KEEP);
    assert(graph_set_signal(g, "wan", "admin_up", true));
    wan->activated = true;
    wan->state = NODE_WAITING;
    socket_notify_subscribers(g, true);
    expect(activated, ok);
    expect(request(g, "WAIT wan admin_up\n", SOCKET_CLOSE), ok);

    int carrier = request(g, "WAIT wan carrier\n", SOCKET_KEEP);
    int assoc = request(g, "WAIT wan associated\n", SOCKET_KEEP);
    expect_pending(carrier);
    expect_pending(assoc);
    assert(graph_set_signal(g, "wan", "carrier", true));
    socket_notify_subscribers(g, true);
    expect(carrier, ok);
    expect_pending(up);

    wan->state = NODE_ACTIVE;
    socket_notify_subscribers(g, true);
    expect(up, ok);
    expect(request(g, "WAIT wan up\n", SOCKET_CLOSE), ok);
    assert(graph_set_signal(g, "wan", "associated", true));
    socket_notify_subscribers(g, true);
    expect(assoc, ok);

    expect(request(g, "WAIT missing up\n", SOCKET_CLOSE),
           "{ \"error\": \"unknown node\" }\n");
    expect(request(g, "WAIT wan up extra\n", SOCKET_CLOSE),
           "{ \"error\": \"invalid syntax\" }\n");

    wan->state = NODE_WAITING;
    int failed = request(g, "WAIT wan up\n", SOCKET_KEEP);
    int watch = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"type\": \"snapshot\"");
    assert(action_result(wan, -ENOSPC, "vlan_add", 200) == ACTION_FAIL);
    wan->state = NODE_FAILED;
    wan->fail_reason = FAIL_ACTION;
    socket_notify_subscribers(g, true);
    expect(failed, "{ \"error\": \"node failed\" }\n");
    char diagnostic[256], reply[512];
    snprintf(diagnostic, sizeof(diagnostic),
             ", \"errno\": %d, \"operation\": \"vlan_add\", \"vid\": 200, \"message\": \"%s\"",
             ENOSPC, strerror(ENOSPC));
    expect_line_contains(watch, diagnostic);
    close(watch);
    watch = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(watch, diagnostic);
    close(watch);
    snprintf(reply, sizeof(reply),
             "{ \"type\": \"status\", \"nodes\": [{ \"id\": \"wan\", \"state\": \"failed\", \"code\": \"failed\"%s }] }\n",
             diagnostic);
    expect(request(g, "STATUS\n", SOCKET_CLOSE), reply);
    snprintf(reply, sizeof(reply),
             "{ \"type\": \"status\", \"id\": \"wan\", \"state\": %d, \"explain\": %d%s }\n",
             NODE_FAILED, EXPLAIN_FAILED, diagnostic);
    expect(request(g, "STATUS wan\n", SOCKET_CLOSE), reply);

    wan->enabled = false;
    socket_notify_subscribers(g, true);
    expect(request(g, "WAIT wan up\n", SOCKET_CLOSE),
           "{ \"error\": \"node disabled\" }\n");
    expect(request(g, "WAIT wan carrier\n", SOCKET_CLOSE), ok);

    int gone = request(g, "WAIT wan never\n", SOCKET_KEEP);
    close(gone);
    struct pollfd pfds[SOCKET_MAX_WAITERS];
    nfds_t count = socket_waiter_pollfds(pfds);
    assert(count == 1);
    assert(poll(pfds, count, 1000) == 1);
    socket_waiter_reap(pfds, count);
    assert(socket_waiter_pollfds(pfds) == 0);

    int pending = request(g, "WAIT wan never\n", SOCKET_KEEP);
    socket_close(-1, NULL);
    expect(pending, "");
    graph_destroy(g);
    /* Topology changes can be observed independently of link readiness. */
    g = graph_create();
    assert(g);
    struct node *br = graph_add_node(g, "br-lan", KIND_L2_BRIDGE);
    struct node *port = graph_add_node(g, "lan2", KIND_LINK_ETHERNET);
    assert(br && port);
    br->enabled = port->enabled = true;
    br->activated = port->activated = true;
    br->state = port->state = NODE_ACTIVE;
    br->present = port->present = true;
    br->kernel_present = port->kernel_present = true;
    port->topo.master = br;
    assert(graph_observe_link(br, 10, 0));
    assert(graph_observe_link(port, 3, 10));
    assert(graph_set_signal(g, "lan2", "carrier", true));

    watch = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"master_ifindex\": 10, \"master_matches\": true");
    socket_notify_subscribers(g, true);
    expect_pending(watch);

    assert(graph_observe_link(port, 3, 0));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch,
        "\"id\": \"lan2\", \"state\": \"up\", \"master_ifindex\": 0, \"master_matches\": false");
    assert(port->activated && port->state == NODE_ACTIVE);
    expect(request(g, "WAIT lan2 activated\n", SOCKET_CLOSE), ok);
    assert(!graph_observe_link(port, 3, 0));
    socket_notify_subscribers(g, true);
    expect_pending(watch);

    const char *commands[] = { "STATUS lan2\n", "STATUS\n", "DUMP\n" };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
        int fd = request(g, commands[i], SOCKET_CLOSE);
        expect_line_contains(fd, "\"master_ifindex\": 0, \"master_matches\": false");
        close(fd);
    }

    assert(graph_observe_link(port, 3, 77));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"master_ifindex\": 77, \"master_matches\": false");
    assert(graph_observe_link(port, 3, 10));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"master_ifindex\": 10, \"master_matches\": true");

    /* Removing the expected master invalidates the comparison. */
    assert(graph_observe_link(br, 0, 0));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"master_ifindex\": 10, \"master_matches\": null");
    close(watch);
    graph_destroy(g);
    puts("wait protocol: OK");
    return 0;
}
