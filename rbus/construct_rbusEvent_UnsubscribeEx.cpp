/*
 * TEST CASES / CONSTRUCTOR: construct_rbusEvent_UnsubscribeEx
 *
 * rbusEvent_UnsubscribeEx(handle, subscription[], numSubscriptions): NULL handle / subscription or numSubscriptions == 0 is INVALID_INPUT, a non-regular handle INVALID_HANDLE.
 * For every entry the stored subscription is looked up in handle->eventSubs (event, filter, interval, duration, rawData = false). Found: with an existing "<id>.<event>" listener it
 * is removed (a failure only warns), _rbus_event_unsubscribe is called, and unless it returned DESTINATION_NOT_FOUND (then SUCCESS) the stored subscription is freed. Not found: the
 * pending async subscription is removed (its result). The result is the one of the last entry.
 * Entries are named Device.Ev0 / Ev1 / Ev2 with interval 10 + i, duration 20 + i, stored ids 500 + i.
 * Inputs crossed: 1 .. 3 entries, stored / not stored / stored for another event, listener present or not, failing removal / unsubscribe / async removal at each position,
 * DESTINATION_NOT_FOUND from the unsubscribe, event names of 10 .. 255 characters (topic "<id>." + name up to and over 256), direct handle, NULL handle / subscription / eventName.
 * Expected (CORRECT behaviour): the return code and the ordered calls (listener lookup / removal with the FULL topic, unsubscribe, free, async removal) of the reference in the runner.
 * spec_* rows are wrong behaviour of the original, they stay failing: a negative count returns SUCCESS, a failure on an earlier entry is overwritten by the next entry's result
 * (the comment says the caller must learn about failures), and a topic of 256 characters or more is cut in topic[256].
 * No array overflow / underflow: topic[256] is written by snprintf. Rows named crash_* abort the original (a NULL eventName in an entry or in a stored subscription goes to strcmp
 * in the lookup): they run LAST and UNFORKED.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, n, {stored}, has, rm_rc, {unsub_rc}, async_rc, evlen, htype, nulls, spec} */
rus_case_t rus_suite[] = {
 {"ok_single_stored",                      1, {1,0,0}, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_three_stored",                       3, {1,1,1}, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_listener_removed",                   1, {1,0,0}, 1, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_listener_remove_fails_still_unsub",  1, {1,0,0}, 1, 6, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_unsub_dest_not_found_is_success",    1, {1,0,0}, 0, 0, {RBUS_ERROR_DESTINATION_NOT_FOUND,0,0}, 0, 0, 0, 0, 0},
 {"ok_unsub_fails_returned",               1, {1,0,0}, 0, 0, {7,0,0}, 0, 0, 0, 0, 0},
 {"ok_last_unsub_fails_returned",          2, {1,1,0}, 0, 0, {0,7,0}, 0, 0, 0, 0, 0},
 {"ok_not_stored_async_removed",           1, {0,0,0}, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_not_stored_async_fails",             1, {0,0,0}, 0, 0, {0,0,0}, 9, 0, 0, 0, 0},
 {"ok_stored_for_other_event",             1, {2,0,0}, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_mixed_stored_and_async",             3, {1,0,1}, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {"ok_event_len_251_topic_255",            1, {1,0,0}, 1, 0, {0,0,0}, 0, 251, 0, 0, 0},
 {"ok_direct_handle",                      1, {1,0,0}, 0, 0, {0,0,0}, 0, 0, 1, 0, 0},
 {"ok_null_handle",                        1, {1,0,0}, 0, 0, {0,0,0}, 0, 0, 0, 1, 0},
 {"ok_null_subscription",                  1, {1,0,0}, 0, 0, {0,0,0}, 0, 0, 0, 2, 0},
 {"ok_zero_count",                         0, {1,0,0}, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 /* wrong behaviour on the original (stay failing) */
 {"spec_negative_count_succeeds",          -1, {1,0,0}, 0, 0, {0,0,0}, 0, 0, 0, 0, 1},
 {"spec_first_unsub_fails_masked",         2, {1,1,0}, 0, 0, {7,0,0}, 0, 0, 0, 0, 1},
 {"spec_first_async_fails_masked",         2, {0,1,0}, 0, 0, {0,0,0}, 9, 0, 0, 0, 1},
 {"spec_event_len_252_topic_256",          1, {1,0,0}, 1, 0, {0,0,0}, 0, 252, 0, 0, 0},
 {"spec_event_len_255_topic_259",          1, {1,0,0}, 1, 0, {0,0,0}, 0, 255, 0, 0, 0},
 /* ---- abort the original (run last, unforked) ---- */
 {"crash_null_event_name_with_stored",     1, {1,0,0}, 0, 0, {0,0,0}, 0, 0, 0, 3, 0},
 {"crash_stored_sub_without_event_name",   1, {4,0,0}, 0, 0, {0,0,0}, 0, 0, 0, 0, 0},
 {NULL, 0, {0,0,0}, 0, 0, {0,0,0}, 0, 0, 0, 0, 0}
};
