#include <stdlib.h>
#include <string.h>
#include <linux/rtnetlink.h>

#include "graph.h"
#include "signal_address.h"

int signal_address_family(const char *name)
{
    if (!strcmp(name, "ipv4"))
        return AF_INET;
    if (!strcmp(name, "ipv6"))
        return AF_INET6;
    return AF_UNSPEC;
}

/* Stable address protocol UAPI values (also build with older headers). */
#define LNMGR_IFA_PROTO 11
#define LNMGR_IFAPROT_KERNEL_RA 2

static bool usable(const struct observed_address *a, int family)
{
    if (a->local.family != family || a->scope != RT_SCOPE_UNIVERSE ||
        (a->flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED)))
        return false;
    const uint8_t *b = a->local.bytes;
    return !((family == AF_INET && b[0] == 169 && b[1] == 254) ||
             (family == AF_INET6 && b[0] == 0xfe && (b[1] & 0xc0) == 0x80));
}

int signal_slaac(const struct node *n)
{
    if (!n->address_known)
        return -1;
    bool unknown = false;
    for (const struct observed_address *a = n->observed_addresses; a; a = a->next) {
        if (!usable(a, AF_INET6))
            continue;
        if (a->proto == LNMGR_IFAPROT_KERNEL_RA)
            return 1;
        unknown |= a->proto == 0;
    }
    return unknown ? -1 : 0;
}

bool signal_address_ready(const struct node *n, int family)
{
    if (!n->kernel_present)
        return false;
    for (const struct observed_address *a = n->observed_addresses; a; a = a->next)
        if (usable(a, family))
            return true;
    return false;
}

static void address_set_changed(struct node *n, int family)
{
    if (family == AF_INET)
        n->ipv4_revision++;
    else
        n->ipv6_revision++;
}

static void remove_address(struct node *n, struct observed_address **pp)
{
    struct observed_address *a = *pp;
    *pp = a->next;
    address_set_changed(n, a->local.family);
    free(a);
    n->address_revision++;
}

bool signal_address_clear(struct node *n)
{
    bool changed = n->observed_addresses != NULL;
    while (n->observed_addresses)
        remove_address(n, &n->observed_addresses);
    return changed;
}

/* Mark and sweep only around a full successful RTM_GETADDR response.
 * A failed dump invalidates the address view rather than claiming readiness
 * from a potentially stale or incomplete snapshot.
 */
void signal_address_dump_begin(struct graph *g)
{
    g->address_incomplete = false;
    for (struct node *n = g->nodes; n; n = n->next)
        for (struct observed_address *a = n->observed_addresses; a; a = a->next)
            a->seen = false;
}

bool signal_address_dump_end(struct graph *g, bool complete)
{
    complete = complete && !g->address_incomplete;
    for (struct node *n = g->nodes; n; n = n->next) {
        if (!complete) {
            n->address_known = false;
            n->address_epoch++;
        } else {
            n->address_known = n->link_known;
        }
        struct observed_address **pp = &n->observed_addresses;
        while (*pp) {
            if (!complete || !(*pp)->seen)
                remove_address(n, pp);
            else
                pp = &(*pp)->next;
        }
    }
    return complete;
}

bool signal_address_apply(struct graph *g, const struct nlmsghdr *nh)
{
    if ((nh->nlmsg_type != RTM_NEWADDR && nh->nlmsg_type != RTM_DELADDR) ||
        nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrmsg)))
        return false;

    const struct ifaddrmsg *ifa = NLMSG_DATA(nh);
    size_t size;
    if (ifa->ifa_family == AF_INET && ifa->ifa_prefixlen <= 32)
        size = 4;
    else if (ifa->ifa_family == AF_INET6 && ifa->ifa_prefixlen <= 128)
        size = 16;
    else
        return false;

    struct node *n = g->nodes;
    while (n && (!n->kernel_present || n->kernel_ifindex != ifa->ifa_index))
        n = n->next;
    if (!n)
        return false;

    const void *local = NULL, *address = NULL;
    uint32_t flags = ifa->ifa_flags;
    uint8_t proto = 0;
    int len = IFA_PAYLOAD(nh);
    for (struct rtattr *a = IFA_RTA(ifa); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        switch (a->rta_type & NLA_TYPE_MASK) {
        case IFA_LOCAL:
            if (RTA_PAYLOAD(a) != size)
                return false;
            local = RTA_DATA(a);
            break;
        case IFA_ADDRESS:
            if (RTA_PAYLOAD(a) != size)
                return false;
            address = RTA_DATA(a);
            break;
        case LNMGR_IFA_PROTO:
            if (RTA_PAYLOAD(a) != sizeof(proto))
                return false;
            memcpy(&proto, RTA_DATA(a), sizeof(proto));
            break;
        case IFA_FLAGS:
            if (RTA_PAYLOAD(a) != sizeof(flags))
                return false;
            memcpy(&flags, RTA_DATA(a), sizeof(flags));
            break;
        }
    }

    /* IFA_LOCAL is essential on point-to-point interfaces (IFA_ADDRESS
     * can describe the peer). IPv6 ordinarily has only IFA_ADDRESS.
     */
    if (!local)
        local = address;
    if (len || !local)
        return false;

    struct ip_address ip = {
        .family = ifa->ifa_family,
        .prefixlen = ifa->ifa_prefixlen,
    };
    memcpy(ip.bytes, local, size);

    struct observed_address **pp = &n->observed_addresses;
    /* Stable ordering by family, address bytes, prefix; independent of
     * dump order, so duplicate notifications don't cause WATCH events. */
    while (*pp) {
        const struct ip_address *old = &(*pp)->local;
        int cmp = (int)old->family - ip.family;
        if (!cmp)
            cmp = memcmp(old->bytes, ip.bytes, sizeof(ip.bytes));
        if (!cmp)
            cmp = (int)old->prefixlen - ip.prefixlen;
        if (cmp >= 0)
            break;
        pp = &(*pp)->next;
    }

    struct observed_address *a = *pp;
    bool exists = a && !memcmp(&a->local, &ip, sizeof(ip));
    if (nh->nlmsg_type == RTM_DELADDR) {
        if (!exists)
            return false;
        remove_address(n, pp);
        return true;
    }

    if (exists) {
        bool ready = signal_address_ready(n, ip.family);
        int slaac = signal_slaac(n);
        a->scope = ifa->ifa_scope;
        a->flags = flags;
        a->proto = proto;
        a->seen = true;
        if (ready == signal_address_ready(n, ip.family) && slaac == signal_slaac(n))
            return false;
    } else {
        a = calloc(1, sizeof(*a));
        if (!a) {
            n->address_known = false;
            n->address_epoch++;
            g->address_incomplete = true;
            return true;
        }
        a->local = ip;
        a->scope = ifa->ifa_scope;
        a->flags = flags;
        a->proto = proto;
        a->seen = true;
        a->next = *pp;
        *pp = a;
        address_set_changed(n, ip.family);
    }
    n->address_revision++;
    return true;
}
