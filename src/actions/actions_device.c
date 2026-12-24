#include <stddef.h>

#include "graph.h"
#include "actions/actions.h"

#include "kernel/kernel_link.h"


static action_result_t device_activate(struct node *n)
{
    if (kernel_link_set_updown(n->id, true) < 0)
        return ACTION_FAIL;

    return ACTION_OK;
}

static void device_deactivate(struct node *n)
{
    kernel_link_set_updown(n->id, false);
}

const struct action_ops action_device_ops = {
    .kind        = KIND_LINK_ETHERNET,   /* reused by multiple kinds */
    .materialize = NULL,
    .activate    = device_activate,
    .deactivate  = device_deactivate,
};