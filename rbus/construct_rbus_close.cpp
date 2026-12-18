/*
 * TEST CASES / CONSTRUCTOR: construct_rbus_close
 *
 * rbus_close(handle): NULL is INVALID_INPUT, a handle that is not in the handle list is INVALID_HANDLE. Otherwise: the marker file /tmp/.rbus/<pid>_<id> is removed; every consumer
 * subscription is unsubscribed (unsubscribe removes it from eventSubs, except when the provider is not found - then rbus_close removes it itself) and freed, the eventSubs
 * vector is destroyed; the message listeners and callback vector, the provider subscriptions, the value-change and async-subscribe state and the element tree are released; the
 * object is unregistered (failure -> INVALID_HANDLE, cleanup goes on); the handle is removed from the list (and freed); when the list is empty the broker connection is closed
 * (failure -> BUS_ERROR) and the process pre-initialisation is undone; the component name copy is freed.
 * Inputs crossed: 0 / 1 / 3 subscriptions with and without "provider not found" results, messageCallbacks / provider subscriptions / element tree present or absent, failing
 * unregister / broker close, other handles open or not, marker file present or absent, component ids 0 / 1 / INT_MAX / negative, names of 5 .. 1000 characters, NULL handle,
 * handle not in the list.
 * Expected (CORRECT behaviour): the return code, the ordered calls and the handle list of the reference in the runner; the marker file is gone.
 * No array overflow / underflow: filename[256] is written by snprintf with size 255. No row aborts the original.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "common.h"

/* {name, nsubs, notfound, msgcb, subs, root, unreg_rc, broker_rc, others, marker, compid, namepad, nulls} */
rclose_case_t rclose_suite[] = {
 {"ok_bare_handle",                       0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0},
 {"ok_full_handle_one_sub",               1, 0, 1, 1, 1, 0, 0, 0, 1, 2, 0, 0},
 {"ok_three_subs",                        3, 0, 1, 0, 0, 0, 0, 0, 1, 3, 0, 0},
 {"ok_three_subs_all_provider_not_found", 3, 7, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0},
 {"ok_three_subs_middle_not_found",       3, 2, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0},
 {"ok_one_sub_not_found",                 1, 1, 1, 1, 1, 0, 0, 0, 1, 6, 0, 0},
 {"ok_message_callbacks_only",            0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 0, 0},
 {"ok_provider_subscriptions_only",       0, 0, 0, 1, 0, 0, 0, 0, 0, 8, 0, 0},
 {"ok_element_tree_only",                 0, 0, 0, 0, 1, 0, 0, 0, 0, 9, 0, 0},
 {"ok_unregister_fails_still_cleans_up",  2, 0, 1, 1, 1, 3, 0, 0, 1, 10, 0, 0},
 {"ok_unregister_fails_with_others",      1, 0, 1, 0, 0, 3, 0, 2, 1, 11, 0, 0},
 {"ok_broker_close_fails",                1, 0, 0, 0, 0, 0, 5, 0, 1, 12, 0, 0},
 {"ok_unregister_and_broker_both_fail",   1, 0, 0, 0, 0, 3, 5, 0, 1, 13, 0, 0},
 {"ok_others_open_keeps_broker",          2, 0, 1, 1, 1, 0, 0, 3, 1, 14, 0, 0},
 {"ok_other_open_unregister_fails",       0, 0, 0, 0, 0, 3, 5, 1, 0, 15, 0, 0},
 {"ok_marker_missing",                    1, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0},
 {"ok_component_id_zero",                 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0},
 {"ok_component_id_int_max",              1, 0, 0, 0, 0, 0, 0, 0, 1, INT_MAX, 0, 0},
 {"ok_component_id_negative",             1, 0, 0, 0, 0, 0, 0, 0, 1, -5, 0, 0},
 {"ok_component_id_int_min",              1, 0, 0, 0, 0, 0, 0, 0, 0, INT_MIN, 0, 0},
 {"ok_name_len_300",                      1, 0, 0, 0, 0, 0, 0, 0, 1, 17, 295, 0},
 {"ok_name_len_1000",                     0, 0, 0, 0, 0, 0, 0, 1, 1, 18, 995, 0},
 {"ok_null_handle",                       0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1},
 {"ok_handle_not_in_list",                1, 0, 1, 1, 1, 0, 0, 1, 1, 19, 0, 2},
 {NULL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
};
