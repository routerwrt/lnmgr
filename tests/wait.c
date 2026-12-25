#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <linux/if.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "graph.h"
#include "config.h"
#include "link_observation.h"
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

static unsigned int action_calls;

static action_result_t count_action(struct node *n)
{
    (void)n;
    action_calls++;
    return ACTION_OK;
}

static void count_deactivate(struct node *n)
{
    (void)count_action(n);
}

static const struct action_ops count_ops = {
    .materialize = count_action,
    .activate = count_action,
    .deactivate = count_deactivate,
};

static void test_passive(void)
{
    char path[] = "/tmp/lnmgr-monitor-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *f = fdopen(fd, "w");
    assert(f);
    fputs("{\"version\":1,\"nodes\":["
          "{\"id\":\"eth0\",\"type\":\"ethernet\",\"enabled\":true},"
          "{\"id\":\"ppp0\",\"type\":\"link\",\"enabled\":true,\"auto\":false}]}", f);
    assert(fclose(f) == 0);

    struct graph *g = graph_create();
    assert(g && config_load_file(g, path) == 0 && graph_prepare(g) == 0);
    unlink(path);
    struct node *eth = graph_find_node(g, "eth0");
    struct node *ppp = graph_find_node(g, "ppp0");
    assert(eth && ppp && !eth->auto_up && !ppp->auto_up);
    eth->actions = ppp->actions = &count_ops;
    action_calls = 0;
    graph_init_presence(g);
    graph_evaluate(g);
    assert(!eth->activated && !ppp->activated && action_calls == 0);
    assert(eth->state == NODE_WAITING && ppp->state == NODE_WAITING);
    int wait_eth = request(g, "WAIT eth0 up\n", SOCKET_KEEP);
    int wait_ppp = request(g, "WAIT ppp0 up\n", SOCKET_KEEP);
    int wait_activated = request(g, "WAIT eth0 activated\n", SOCKET_KEEP);
    expect_pending(wait_eth);
    expect_pending(wait_ppp);
    expect_pending(wait_activated);
    int watch = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"type\": \"snapshot\"");

    /* Initially absent, then present but no carrier. */
    observe_link(g, "eth0", 3, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"state\": \"waiting\"");
    expect_pending(wait_eth);

    /* Manual admin/carrier up satisfies normal readiness, without actions. */
    observe_link(g, "eth0", 3, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    const char ready[] = "\"id\": \"eth0\", \"state\": \"up\", \"present\": true, \"activated\": false";
    expect_line_contains(watch, ready);
    expect(wait_eth, ok);
    expect(request(g, "WAIT eth0 up\n", SOCKET_CLOSE), ok);
    expect_pending(wait_activated);
    assert(eth->state == NODE_ACTIVE && !eth->activated && action_calls == 0);

    const char *commands[] = { "STATUS eth0\n", "STATUS\n" };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
        fd = request(g, commands[i], SOCKET_CLOSE);
        expect_line_contains(fd, ready);
        close(fd);
    }
    expect(request(g, "STATUS missing\n", SOCKET_CLOSE),
           "{ \"error\": \"unknown node\" }\n");

    /* Admin down and up: observe changes, never request actions. */
    observe_link(g, "eth0", 3, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"state\": \"waiting\"");
    wait_eth = request(g, "WAIT eth0 up\n", SOCKET_KEEP);
    expect_pending(wait_eth);
    observe_link(g, "eth0", 3, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, ready);
    expect(wait_eth, ok);

    /* An externally created generic netdevice can be monitored identically. */
    observe_link(g, "ppp0", 12, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"id\": \"ppp0\", \"state\": \"up\"");
    expect(wait_ppp, ok);
    assert(!ppp->activated);
    observe_link(g, "ppp0", 12, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"id\": \"ppp0\", \"state\": \"waiting\"");
    wait_ppp = request(g, "WAIT ppp0 up\n", SOCKET_KEEP);
    expect_pending(wait_ppp);
    observe_link(g, "ppp0", 13, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"id\": \"ppp0\", \"state\": \"up\"");
    expect(wait_ppp, ok);
    assert(!ppp->activated && action_calls == 0);

    /* Explicit readiness dependencies still matter, irrespective of auto. */
    assert(graph_add_require(g, "eth0", "ppp0") == 0);
    graph_evaluate(g);
    assert(eth->state == NODE_ACTIVE);
    observe_link(g, "ppp0", 13, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"id\": \"ppp0\", \"state\": \"waiting\"");
    expect_line_contains(watch, "\"id\": \"eth0\", \"state\": \"waiting\"");
    assert(eth->state == NODE_WAITING);
    observe_link(g, "ppp0", 14, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"id\": \"ppp0\", \"state\": \"up\"");
    expect_line_contains(watch, ready);

    /* Even explicitly disabling a monitored node does not bring it down. */
    assert(graph_disable_node(g, "eth0") == 0);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect(wait_activated, "{ \"error\": \"node disabled\" }\n");
    expect_line_contains(watch, "\"state\": \"disabled\"");
    assert(action_calls == 0);
    close(watch);
    graph_destroy(g);
    puts("passive monitoring: OK");
}

static void test_passive_virtual(void)
{
    struct graph *g = graph_create();
    assert(g && config_load_file(g, "examples/basic_vlan.json") == 0 &&
           graph_prepare(g) == 0);
    struct node *wan = graph_find_node(g, "wan");
    struct node *vlan = graph_find_node(g, "wan.7");
    struct node *br = graph_add_node(g, "br-test", KIND_L2_BRIDGE);
    assert(wan && vlan && br);
    br->enabled = true;
    wan->auto_up = vlan->auto_up = false;
    wan->actions = vlan->actions = br->actions = &count_ops;
    action_calls = 0;
    graph_init_presence(g);
    graph_evaluate(g);
    assert(br->state == NODE_WAITING && vlan->state == NODE_WAITING);
    observe_link(g, "wan", 2, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "wan.7", 9, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "br-test", 10, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(wan->state == NODE_ACTIVE && vlan->state == NODE_ACTIVE &&
           br->state == NODE_ACTIVE);
    assert(!wan->activated && !vlan->activated && !br->activated);
    observe_link(g, "br-test", 10, 0, 0, AF_UNSPEC, RTM_DELLINK);
    observe_link(g, "wan.7", 9, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    assert(br->state == NODE_WAITING && vlan->state == NODE_WAITING);
    assert(action_calls == 0);
    graph_destroy(g);
    puts("passive virtual links: OK");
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
           "{ \"type\": \"status\", \"nodes\": [{ \"id\": \"wan\", \"state\": \"waiting\", \"code\": \"signal\", \"present\": false, \"activated\": false }] }\n");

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
             "{ \"type\": \"status\", \"nodes\": [{ \"id\": \"wan\", \"state\": \"failed\", \"code\": \"failed\", \"present\": true, \"activated\": true%s, \"signals\": {\"associated\": true, \"carrier\": true, \"admin_up\": true} }] }\n",
             diagnostic);
    expect(request(g, "STATUS\n", SOCKET_CLOSE), reply);
    snprintf(reply, sizeof(reply),
             "{ \"type\": \"status\", \"id\": \"wan\", \"state\": \"failed\", \"code\": \"failed\", \"present\": true, \"activated\": true%s, \"signals\": {\"associated\": true, \"carrier\": true, \"admin_up\": true} }\n",
             diagnostic);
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
        "\"id\": \"lan2\", \"state\": \"up\", \"present\": true, \"activated\": true, \"master_ifindex\": 0, \"master_matches\": false");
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
    test_passive();
    test_passive_virtual();
    return 0;
}
