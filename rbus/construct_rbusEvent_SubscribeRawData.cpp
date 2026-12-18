/*
 * TEST CASES / CONSTRUCTOR: construct_rbusEvent_SubscribeRawData
 *
 * rbusEvent_SubscribeRawData(handle, eventName, handler, userData, timeout): NULL handle / eventName / handler is INVALID_INPUT, a non-regular handle INVALID_HANDLE. The raw-data
 * subscription is made (rbusEvent_SubscribeWithRetries(..., filter NULL, 0, 0, timeout, rawData = true)); a failure is returned. Then the subscription wrapper is looked up in
 * handle->eventSubs; none -> INVALID_INPUT. With a private (direct) connection for the event: an existing "rawdata.<event>" listener is removed (a failing removal only warns) and a
 * private listener for the event name is added; without one: a listener for "rawdata.<event>" is added. The listener result is returned.
 * Inputs crossed: subscribe results, missing wrapper, private / normal connection, existing listener, failing listener removal / add, timeouts 5000 / -1, event names of 9 .. 255
 * characters ("rawdata." + name up to and over the 256 character limit), direct handle, NULL handle / eventName / handler / eventSubs.
 * Expected (CORRECT behaviour): the return code and the ordered calls (subscribe with its arguments, listener lookup / removal / add with the FULL topic, subscription id and the
 * subscription as listener data) of the reference in the runner. spec_* rows are wrong behaviour of the original, they stay failing: a topic "rawdata.<event>" of 256 characters or
 * more is cut in rawDataTopic[256], so the listener is registered / looked up under a different topic than the one that is published.
 * No array overflow / underflow: rawDataTopic[256] is written by snprintf. No row aborts the original.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, evlen, sub_rc, nosub, priv, haslist, rem_rc, add_rc, timeout, htype, nulls} */
rsrd_case_t rsrd_suite[] = {
 {"ok_subscribe_listener_added",          0, 0, 0, 0, 0, 0, 0, 5000, 0, 0},
 {"ok_timeout_minus_1",                   0, 0, 0, 0, 0, 0, 0, -1, 0, 0},
 {"ok_subscribe_fails_returned",          0, 7, 0, 0, 0, 0, 0, 5000, 0, 0},
 {"ok_subscribe_fails_private",           0, 7, 0, 1, 1, 0, 0, 5000, 0, 0},
 {"ok_no_wrapper_in_eventsubs",           0, 0, 1, 0, 0, 0, 0, 5000, 0, 0},
 {"ok_no_wrapper_private",                0, 0, 1, 1, 1, 0, 0, 5000, 0, 0},
 {"ok_add_listener_fails",                0, 0, 0, 0, 0, 0, 9, 5000, 0, 0},
 {"ok_private_no_old_listener",           0, 0, 0, 1, 0, 0, 0, 5000, 0, 0},
 {"ok_private_old_listener_removed",      0, 0, 0, 1, 1, 0, 0, 5000, 0, 0},
 {"ok_private_remove_fails_still_adds",   0, 0, 0, 1, 1, 6, 0, 5000, 0, 0},
 {"ok_private_add_fails",                 0, 0, 0, 1, 0, 0, 9, 5000, 0, 0},
 {"ok_normal_ignores_existing_listener",  0, 0, 0, 0, 1, 0, 0, 5000, 0, 0},
 {"ok_event_len_100",                     100, 0, 0, 0, 0, 0, 0, 5000, 0, 0},
 {"ok_event_len_247_topic_255",           247, 0, 0, 0, 0, 0, 0, 5000, 0, 0},
 {"ok_private_event_len_247_old_listener", 247, 0, 0, 1, 1, 0, 0, 5000, 0, 0},
 {"ok_direct_handle",                     0, 0, 0, 0, 0, 0, 0, 5000, 1, 0},
 {"ok_null_handle",                       0, 0, 0, 0, 0, 0, 0, 5000, 0, 1},
 {"ok_null_event_name",                   0, 0, 0, 0, 0, 0, 0, 5000, 0, 2},
 {"ok_null_handler",                      0, 0, 0, 0, 0, 0, 0, 5000, 0, 3},
 {"ok_null_event_subs",                   0, 0, 0, 0, 0, 0, 0, 5000, 0, 4},
 /* wrong behaviour on the original (stay failing): topic longer than 255 characters is cut */
 {"spec_event_len_248_topic_256",         248, 0, 0, 0, 0, 0, 0, 5000, 0, 0},
 {"spec_event_len_255_topic_263",         255, 0, 0, 0, 0, 0, 0, 5000, 0, 0},
 {"spec_private_event_len_255_topic_cut",            255, 0, 0, 1, 0, 0, 0, 5000, 0, 0},
 {"spec_private_event_len_248_old_listener_topic_cut", 248, 0, 0, 1, 1, 0, 0, 5000, 0, 0},
 {NULL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
};
