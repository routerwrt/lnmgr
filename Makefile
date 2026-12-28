CC ?= cc

BASE_CFLAGS := \
  -Wall -Wextra \
  -Wformat -Wformat-security \
  -Wshadow \
  -Wpointer-arith \
  -Wstrict-prototypes \
  -Wmissing-prototypes \
  -Werror=implicit-function-declaration

# POSIX.1-2008 for fcntl, sigaction, pipe, poll
BASE_CPPFLAGS := \
  -Isrc \
  -D_POSIX_C_SOURCE=200809L

CFLAGS   += $(BASE_CFLAGS)
CPPFLAGS += $(BASE_CPPFLAGS)

DAEMON_CFLAGS = $(CFLAGS)

ifeq ($(DEBUG),1)
DAEMON_CFLAGS += -DLNMGR_DEBUG
endif

CLI_CFLAGS    = $(CFLAGS)

all: lnmgrd lnmgr

# -----------------------------
# Daemon
# -----------------------------


SRC = \
    src/lnmgrd.c \
    src/node.c \
    src/graph.c \
    src/actions/actions.c \
    src/actions/actions_device.c \
    src/actions/actions_vlan.c \
    src/actions/actions_macipvlan.c \
    src/actions/actions_virtual.c \
    src/actions/actions_bond.c \
    src/actions/actions_batadv.c \
    src/actions/actions_vrf.c \
    src/actions/actions_tunnel.c \
    src/actions/actions_bridge.c \
    src/actions/actions_bridge_port.c \
    src/lnmgr_status.c \
    src/config_helper.c \
    src/config.c \
    src/socket.c \
    src/json/jsmn_impl.c \
    src/enum_str.c \
    src/signal/signal_netlink.c \
    src/signal/signal_address.c \
    src/signal/signal_route.c \
    src/signal/signal_vrf.c \
    src/signal/signal_nl80211.c \
    src/signal/signal_genl.c \
    src/signal/signal_ethtool.c \
    src/signal/signal_batadv.c \
    src/kernel/kernel_link.c \
    src/kernel/kernel_netlink.c \
    src/kernel/kernel_stats.c \
    src/kernel/kernel_link_attrs.c \
    src/kernel/kernel_ethtool.c \
    src/kernel/kernel_address.c \
    src/kernel/kernel_route.c \
    src/kernel/kernel_vlan.c \
    src/kernel/kernel_macipvlan.c \
    src/kernel/kernel_virtual.c \
    src/kernel/kernel_can.c \
    src/kernel/kernel_tuntap.c \
    src/kernel/kernel_bond.c \
    src/kernel/kernel_batadv.c \
    src/kernel/kernel_vrf.c \
    src/kernel/kernel_tunnel.c \
    src/kernel/kernel_bridge.c \
    src/features/features.c \
    src/features/features_master.c \
    src/features/features_address.c \
    src/features/features_link_attrs.c \
    src/features/features_offload.c \
    src/features/features_route.c \
    src/features/features_vlan.c \
    src/features/features_macipvlan.c \
    src/features/features_peer.c \
    src/features/features_can.c \
    src/features/features_tuntap.c \
    src/features/features_vpn.c \
    src/features/features_bond.c \
    src/features/features_batadv.c \
    src/features/features_vrf.c \
    src/features/features_tunnel.c \
    src/features/features_overlay.c \
    src/features/features_bridge.c \
    src/features/features_bridge_port.c

DAEMON_OBJ = $(SRC:.c=.daemon.o)

%.daemon.o: %.c
	$(CC) $(CPPFLAGS) $(DAEMON_CFLAGS) -c -o $@ $<

lnmgrd: $(DAEMON_OBJ)
	$(CC) $(LDFLAGS) -o $@ $(DAEMON_OBJ)

# -----------------------------
# CLI
# -----------------------------

CLI_SRC = cli/lnmgr.c
CLI_OBJ = $(CLI_SRC:.c=.cli.o)

%.cli.o: %.c
	$(CC) $(CPPFLAGS) $(CLI_CFLAGS) -c -o $@ $<

lnmgr: $(CLI_OBJ)
	$(CC) $(LDFLAGS) -o $@ $(CLI_OBJ)

# -----------------------------
# Misc
# -----------------------------

test-protocol:
	@tests/protocol_golden.sh

clean:
	rm -f $(DAEMON_OBJ) $(CLI_OBJ) lnmgr lnmgrd build-test-basic-bridge build-test-wait build-test-wait-cli build-test-basic-vlan build-test-basic-wifi build-test-basic-addresses build-test-address-sync build-test-check build-test-basic-routes build-test-basic-virtual build-test-link-attributes build-test-basic-bond build-test-basic-macipvlan build-test-basic-vrf build-test-basic-tunnels build-test-basic-tuntap build-test-basic-vpn build-test-offload build-test-basic-can build-test-stats build-test-basic-batadv build-test-netlink-wait build-test-netlink-batch build-test-daemon-lifecycle build-test-control-socket

.PHONY: all clean test-protocol

test-basic-bridge: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-basic-bridge tests/basic_bridge.c $^ \
	    -Wl,--wrap=if_nametoindex,--wrap=socket,--wrap=sendto,--wrap=recvmsg,--wrap=close
	./build-test-basic-bridge
	rm -f build-test-basic-bridge

.PHONY: test-basic-bridge

test-wait: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-wait tests/wait.c $^ -Wl,--wrap=getsockopt,--wrap=if_indextoname,--wrap=clock_gettime,--wrap=calloc,--wrap=malloc,--wrap=realloc,--wrap=strdup
	./build-test-wait
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-wait-cli cli/lnmgr.c tests/wait_cli_socket.c -Wl,--wrap=socket,--wrap=connect
	python3 tests/wait_cli.py
	rm -f build-test-wait build-test-wait-cli

.PHONY: test-wait

test-basic-vlan: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-basic-vlan tests/basic_vlan.c $^ \
	    -Wl,--wrap=if_nametoindex,--wrap=socket,--wrap=sendto,--wrap=recvmsg,--wrap=close
	./build-test-basic-vlan
	rm -f build-test-basic-vlan

.PHONY: test-basic-vlan

test-basic-wifi: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-basic-wifi tests/basic_wifi.c $^ \
	    -Wl,--wrap=socket,--wrap=bind,--wrap=setsockopt,--wrap=send,--wrap=recvmsg,--wrap=recvfrom,--wrap=close \
	    -Wl,--wrap=if_nametoindex,--wrap=if_indextoname,--wrap=kernel_link_exists \
	    -Wl,--wrap=kernel_bridge_create,--wrap=kernel_bridge_add_port \
	    -Wl,--wrap=kernel_link_set_updown,--wrap=kernel_bridge_vlan_add
	./build-test-basic-wifi
	rm -f build-test-basic-wifi

.PHONY: test-basic-wifi

test-basic-addresses: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-basic-addresses tests/basic_addresses.c $^ \
	    -Wl,--wrap=if_nametoindex,--wrap=kernel_link_set_updown,--wrap=kernel_bridge_create \
	    -Wl,--wrap=kernel_vlan_create,--wrap=kernel_rtnl_ack,--wrap=getifaddrs,--wrap=freeifaddrs
	./build-test-basic-addresses
	rm -f build-test-basic-addresses

.PHONY: test-basic-addresses

test-address-sync: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-address-sync tests/address_sync.c $^ \
	    -Wl,--wrap=socket,--wrap=setsockopt,--wrap=bind,--wrap=send,--wrap=recvmsg \
	    -Wl,--wrap=kernel_rtnl_getlink,--wrap=if_indextoname,--wrap=poll
	./build-test-address-sync
	rm -f build-test-address-sync

.PHONY: test-address-sync

# Host regression: the wrapped daemon aborts if validation enters any
# kernel-facing initialization or action.
test-check: all
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-check tests/check_no_io.c $(DAEMON_OBJ) \
	    -Wl,--wrap=socket,--wrap=pipe,--wrap=epoll_create1,--wrap=unlink \
	    -Wl,--wrap=if_nametoindex,--wrap=getifaddrs
	python3 tests/check.py
	rm -f build-test-check

.PHONY: test-check

test-basic-routes: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-basic-routes tests/basic_routes.c $^ \
	    -Wl,--wrap=if_nametoindex,--wrap=kernel_link_set_updown,--wrap=kernel_rtnl_ack \
	    -Wl,--wrap=socket,--wrap=sendto,--wrap=recvmsg
	./build-test-basic-routes
	rm -f build-test-basic-routes

.PHONY: test-basic-routes

test-basic-virtual: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-basic-virtual tests/basic_virtual.c $^ \
	    -Wl,--wrap=if_nametoindex,--wrap=socket,--wrap=sendto,--wrap=recvmsg,--wrap=close \
	    -Wl,--wrap=kernel_bridge_create,--wrap=kernel_bridge_add_port
	./build-test-basic-virtual
	rm -f build-test-basic-virtual

.PHONY: test-basic-virtual

test-link-attributes: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-link-attributes tests/link_attributes.c $^ \
	    -Wl,--wrap=if_nametoindex,--wrap=socket,--wrap=sendto,--wrap=recvmsg,--wrap=close \
	    -Wl,--wrap=kernel_dummy_create
	./build-test-link-attributes
	rm -f build-test-link-attributes

.PHONY: test-link-attributes

test-basic-bond: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-basic-bond tests/basic_bond.c $^ \
	    -Wl,--wrap=if_nametoindex,--wrap=kernel_rtnl_ack,--wrap=kernel_rtnl_getlink \
	    -Wl,--wrap=kernel_link_set_updown,--wrap=kernel_veth_create,--wrap=kernel_bridge_create \
	    -Wl,--wrap=kernel_bridge_add_port,--wrap=kernel_vlan_create,--wrap=kernel_address_add
	./build-test-basic-bond
	rm -f build-test-basic-bond

.PHONY: test-basic-bond

test-basic-macipvlan: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-basic-macipvlan tests/basic_macipvlan.c $^ \
	    -Wl,--wrap=if_nametoindex,--wrap=if_nameindex,--wrap=if_freenameindex \
	    -Wl,--wrap=kernel_rtnl_ack,--wrap=kernel_rtnl_getlink,--wrap=kernel_link_set_updown
	./build-test-basic-macipvlan
	rm -f build-test-basic-macipvlan

.PHONY: test-basic-macipvlan

test-basic-vrf: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-basic-vrf tests/basic_vrf.c $^ \
	    -Wl,--wrap=if_nametoindex,--wrap=kernel_rtnl_ack,--wrap=kernel_rtnl_getlink \
	    -Wl,--wrap=kernel_link_set_updown,--wrap=kernel_veth_create,--wrap=kernel_dummy_create \
	    -Wl,--wrap=kernel_bridge_create,--wrap=kernel_bridge_add_port,--wrap=kernel_bridge_vlan_add \
	    -Wl,--wrap=kernel_bond_create,--wrap=kernel_bond_add_port,--wrap=kernel_vlan_create \
	    -Wl,--wrap=kernel_address_add,--wrap=kernel_route_add
	./build-test-basic-vrf
	rm -f build-test-basic-vrf

.PHONY: test-basic-vrf

test-basic-tunnels: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-basic-tunnels tests/basic_tunnels.c $^ \
	    -Wl,--wrap=if_nametoindex,--wrap=kernel_rtnl_ack,--wrap=kernel_rtnl_getlink \
	    -Wl,--wrap=kernel_link_set_updown,--wrap=kernel_veth_create \
	    -Wl,--wrap=kernel_bridge_create,--wrap=kernel_bridge_add_port,--wrap=kernel_bridge_vlan_add \
	    -Wl,--wrap=kernel_address_add,--wrap=kernel_route_add \
	    -Wl,--wrap=kernel_vrf_create,--wrap=kernel_vrf_add_port
	./build-test-basic-tunnels
	rm -f build-test-basic-tunnels

.PHONY: test-basic-tunnels

test-basic-tuntap: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-basic-tuntap tests/basic_tuntap.c $^ \
	    -Wl,--wrap=if_nametoindex,--wrap=open,--wrap=close,--wrap=ioctl \
	    -Wl,--wrap=kernel_rtnl_getlink,--wrap=kernel_rtnl_ack,--wrap=kernel_link_set_updown \
	    -Wl,--wrap=kernel_bridge_create,--wrap=kernel_bridge_add_port,--wrap=kernel_bridge_vlan_add
	./build-test-basic-tuntap
	rm -f build-test-basic-tuntap

.PHONY: test-basic-tuntap

test-basic-vpn: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-basic-vpn tests/basic_vpn.c $^ \
	    -Wl,--wrap=if_nametoindex,--wrap=kernel_rtnl_ack,--wrap=kernel_rtnl_getlink \
	    -Wl,--wrap=kernel_link_set_updown,--wrap=kernel_address_add,--wrap=kernel_route_add
	./build-test-basic-vpn
	rm -f build-test-basic-vpn

.PHONY: test-basic-vpn

test-offload: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-offload tests/offload.c $^ \
	    -Wl,--wrap=socket,--wrap=ioctl,--wrap=close \
	    -Wl,--wrap=kernel_link_set_updown,--wrap=kernel_address_add
	./build-test-offload
	rm -f build-test-offload

.PHONY: test-offload

test-basic-can: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-basic-can tests/basic_can.c $^ \
	    -Wl,--wrap=if_nametoindex,--wrap=kernel_rtnl_getlink,--wrap=kernel_rtnl_ack \
	    -Wl,--wrap=kernel_link_set_updown
	./build-test-basic-can
	rm -f build-test-basic-can

.PHONY: test-basic-can

test-stats: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-stats tests/stats.c $^ \
	    -Wl,--wrap=socket,--wrap=sendto,--wrap=recvmsg,--wrap=poll,--wrap=close
	./build-test-stats
	rm -f build-test-stats

.PHONY: test-stats

test-basic-batadv: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-basic-batadv tests/basic_batadv.c $^ \
	    -Wl,--wrap=if_nametoindex,--wrap=kernel_rtnl_ack,--wrap=kernel_rtnl_getlink,--wrap=kernel_link_set_updown \
	    -Wl,--wrap=socket,--wrap=bind,--wrap=setsockopt,--wrap=close,--wrap=send,--wrap=recvmsg,--wrap=recvfrom
	./build-test-basic-batadv
	rm -f build-test-basic-batadv

.PHONY: test-basic-batadv

test-netlink-wait: src/kernel/kernel_link.daemon.o src/kernel/kernel_netlink.daemon.o
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-netlink-wait tests/netlink_wait.c $^ \
	    -Wl,--wrap=socket,--wrap=sendto,--wrap=recvmsg,--wrap=poll,--wrap=close,--wrap=clock_gettime
	./build-test-netlink-wait
	rm -f build-test-netlink-wait

.PHONY: test-netlink-wait

test-daemon-lifecycle: $(DAEMON_OBJ)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-daemon-lifecycle tests/daemon_lifecycle.c $^ \
	    -Wl,--wrap=socket_listen,--wrap=socket_close,--wrap=signal_netlink_fd,--wrap=signal_netlink_sync \
	    -Wl,--wrap=signal_netlink_close,--wrap=signal_nl80211_fd,--wrap=signal_ethtool_fd \
	    -Wl,--wrap=epoll_create1,--wrap=accept4
	python3 tests/daemon_lifecycle.py
	rm -f build-test-daemon-lifecycle

.PHONY: test-daemon-lifecycle

test-control-socket: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-control-socket tests/control_socket.c $^ \
	    -Wl,--wrap=socket,--wrap=bind,--wrap=connect,--wrap=listen
	./build-test-control-socket
	rm -f build-test-control-socket

.PHONY: test-control-socket


test-netlink-batch: $(filter-out src/lnmgrd.daemon.o,$(DAEMON_OBJ))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o build-test-netlink-batch tests/netlink_batch.c $^ \
	    -Wl,--wrap=recvmsg,--wrap=recvfrom
	./build-test-netlink-batch
	rm -f build-test-netlink-batch

.PHONY: test-netlink-batch
