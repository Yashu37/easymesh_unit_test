/*
 * TEST CASES / CONSTRUCTOR: construct_rbusEvent_SubscribeExRawData
 *
 * rbusEvent_SubscribeExRawData(handle, subscription[], numSubscriptions, timeout): NULL handle / subscription or numSubscriptions == 0 is INVALID_INPUT, a non-regular handle
 * INVALID_HANDLE. For each entry: no handler -> INVALID_INPUT and stop; rbusEvent_SubscribeWithRetries(entry's event, handler, userData, filter, interval, duration, timeout,
 * publishOnSubscribe, rawData = true); a failure undoes the entries before it (rbusEvent_UnsubscribeEx(handle, subscription, i)) and stops with that error. After a successful
 * subscribe the entry's wrapper is looked up in handle->eventSubs; with a private connection for the event an existing "rawdata.<event>" listener is removed (a failing removal
 * only warns) and a private listener for the event name is added, otherwise a listener for "rawdata.<event>" is added; the listener result is the result.
 * Entries are named Device.Ev0 / Ev1 / Ev2 with interval 10 + i, duration 20 + i, publishOnSubscribe = i odd.
 * Inputs crossed: 1 .. 3 entries, failing subscribe at each position, private / normal connection per entry, existing listener, failing removal / add at each position, missing
 * wrapper, entry without handler, event name of 10 .. 255 characters, numSubscriptions negative / 0, direct handle, NULL handle / subscription / event name.
 * Expected (CORRECT behaviour): the return code and the ordered calls (subscribe with all arguments, listener lookup / removal / add with the FULL topic, subscription id and the
 * subscription as listener data, rollback) of the reference in the runner; a missing wrapper is INVALID_INPUT (like rbusEvent_SubscribeRawData). spec_* rows are wrong behaviour of
 * the original, they stay failing: a negative count returns SUCCESS without subscribing, an entry without handler stops without undoing the earlier entries (the "transaction"), a
 * failing listener add is overwritten by the next entry's result, and a topic of 256 characters or more is cut in rawDataTopic[256].
 * No array overflow / underflow: rawDataTopic[256] is written by snprintf. Rows named crash_* abort the original (a missing wrapper dereferences subInternal NULL, a NULL event
 * name faults in the subscribe): they run LAST and UNFORKED.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, n, {sub_rc}, nosub, priv, haslist, rem_rc, {add_rc}, nohandler, evlen, htype, nulls, spec} */
rsx_case_t rsx_suite[] = {
 {"ok_single_entry",                         1, {0,0,0}, 0, 0, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_three_entries",                        3, {0,0,0}, 0, 0, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_private_entry",                        1, {0,0,0}, 0, 1, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_private_old_listener_removed",         1, {0,0,0}, 0, 1, 1, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_private_remove_fails_still_adds",      1, {0,0,0}, 0, 1, 1, 6, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_mixed_private_and_normal",             3, {0,0,0}, 0, 2, 2, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_first_subscribe_fails",                3, {7,0,0}, 0, 0, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_second_subscribe_fails_rolls_back",    3, {0,7,0}, 0, 0, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_third_subscribe_fails_rolls_back",     3, {0,0,7}, 0, 1, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_last_listener_add_fails_returned",     2, {0,0,0}, 0, 0, 0, 0, {0,9,0}, 0, 0, 0, 0, 0},
 {"ok_last_private_add_fails_returned",      2, {0,0,0}, 0, 2, 0, 0, {0,9,0}, 0, 0, 0, 0, 0},
 {"ok_first_entry_no_handler",               2, {0,0,0}, 0, 0, 0, 0, {0,0,0}, 1, 0, 0, 0, 0},
 {"ok_event_len_247_topic_255",              1, {0,0,0}, 0, 0, 0, 0, {0,0,0}, 0, 247, 0, 0, 0},
 {"ok_direct_handle",                        1, {0,0,0}, 0, 0, 0, 0, {0,0,0}, 0, 0, 1, 0, 0},
 {"ok_null_handle",                          1, {0,0,0}, 0, 0, 0, 0, {0,0,0}, 0, 0, 0, 1, 0},
 {"ok_null_subscription",                    1, {0,0,0}, 0, 0, 0, 0, {0,0,0}, 0, 0, 0, 2, 0},
 {"ok_zero_count",                           0, {0,0,0}, 0, 0, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 /* wrong behaviour on the original (stay failing) */
 {"spec_negative_count_succeeds",            -1, {0,0,0}, 0, 0, 0, 0, {0,0,0}, 0, 0, 0, 0, 1},
 {"spec_second_entry_no_handler_no_rollback", 2, {0,0,0}, 0, 0, 0, 0, {0,0,0}, 2, 0, 0, 0, 2},
 {"spec_first_listener_add_fails_masked",    2, {0,0,0}, 0, 0, 0, 0, {9,0,0}, 0, 0, 0, 0, 1},
 {"spec_first_private_add_fails_masked",     2, {0,0,0}, 0, 1, 0, 0, {9,0,0}, 0, 0, 0, 0, 1},
 {"spec_event_len_248_topic_cut",            1, {0,0,0}, 0, 0, 0, 0, {0,0,0}, 0, 248, 0, 0, 0},
 {"spec_private_event_len_248_old_listener_topic_cut", 1, {0,0,0}, 0, 1, 1, 0, {0,0,0}, 0, 248, 0, 0, 0},
 /* ---- abort the original (run last, unforked) ---- */
 {"crash_wrapper_missing_normal",            1, {0,0,0}, 1, 0, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"crash_wrapper_missing_private",           1, {0,0,0}, 1, 1, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"crash_wrapper_missing_second_entry",      2, {0,0,0}, 2, 0, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"crash_null_event_name",                   1, {0,0,0}, 0, 0, 0, 0, {0,0,0}, 0, 0, 0, 3, 0},
 {NULL, 0, {0,0,0}, 0, 0, 0, 0, {0,0,0}, 0, 0, 0, 0, 0}
};
