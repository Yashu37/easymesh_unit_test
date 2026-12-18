/*
 * TEST CASES / CONSTRUCTOR: construct_rbus_event_unsubscribe
 *
 * _rbus_event_unsubscribe(handle, subInternal): builds the subscribe payload (componentId, interval, duration, filter flag [+ filter]); for a rawData subscription it removes the
 * private listener (when a private connection exists for the event) or the "rawdata.<event>" listener (when one exists); then rbus_unsubscribeFromEvent(NULL, event, payload,
 * rawData). Result ENTRY_NOT_FOUND: the subscription is marked dirty, stays in handle->eventSubs and DESTINATION_NOT_FOUND is returned; any other result: the subscription is
 * removed from eventSubs (the item itself is freed by the caller) and SUCCESS is returned.
 * Inputs crossed: plain / raw / raw with private connection / raw with and without a listener, interval / duration / component id values, filter or not, core results 0 / 17 /
 * other / INVALID_PARAM (event name of 256 characters or more), subscription in or not in eventSubs (other items around it), event names of 9 .. 300 characters (raw topic
 * "rawdata." + name up to and over the 256 character limit), NULL event name, NULL handle / subInternal / sub / eventSubs.
 * Expected (CORRECT behaviour): the return code, the ordered listener / unsubscribe calls (with the full topic and the decoded payload) and the eventSubs content / dirty flag of
 * the reference in the runner; NULL handle / subInternal / sub / eventSubs are refused with INVALID_INPUT. spec_* rows are wrong behaviour of the original, they stay failing: a
 * raw topic of 256 characters or more is cut in rawDataTopic[256] (the listener lookup / removal then uses a different topic than the one that was registered).
 * No array overflow / underflow: rawDataTopic[256] is written by snprintf. Rows named crash_* abort the original (NULL arguments): they run LAST and UNFORKED.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, evlen, interval, duration, comp, filter, raw, priv, haslist, core_rc, insub, nulls} */
reu_case_t reu_suite[] = {
 {"ok_plain",                           0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0},
 {"ok_interval_duration_comp",          0, 1000, 2000, 7, 0, 0, 0, 0, 0, 1, 0},
 {"ok_negative_values",                 0, -1, -2, -3, 0, 0, 0, 0, 0, 1, 0},
 {"ok_with_filter",                     0, 5, 6, 7, 1, 0, 0, 0, 0, 1, 0},
 {"ok_core_not_found_stays_dirty",      0, 5, 6, 7, 0, 0, 0, 0, 17, 1, 0},
 {"ok_core_other_error_removed",        0, 5, 6, 7, 0, 0, 0, 0, 5, 1, 0},
 {"ok_not_in_vector",                   0, 5, 6, 7, 0, 0, 0, 0, 0, 0, 0},
 {"ok_raw_private_connection",          0, 5, 6, 7, 0, 1, 1, 0, 0, 1, 0},
 {"ok_raw_private_connection_listener", 0, 5, 6, 7, 0, 1, 1, 1, 0, 1, 0},
 {"ok_raw_listener_exists",             0, 5, 6, 7, 0, 1, 0, 1, 0, 1, 0},
 {"ok_raw_no_listener",                 0, 5, 6, 7, 0, 1, 0, 0, 0, 1, 0},
 {"ok_raw_core_not_found",              0, 5, 6, 7, 1, 1, 0, 1, 17, 1, 0},
 {"ok_not_raw_ignores_listener",        0, 5, 6, 7, 0, 0, 1, 1, 0, 1, 0},
 {"ok_event_len_255",                   255, 5, 6, 7, 0, 0, 0, 0, 0, 1, 0},
 {"ok_event_len_256_refused_by_core",   256, 5, 6, 7, 0, 0, 0, 0, 0, 1, 0},
 {"ok_event_len_300_refused_by_core",   300, 5, 6, 7, 0, 0, 0, 0, 0, 1, 0},
 {"ok_raw_event_len_100",               100, 5, 6, 7, 0, 1, 0, 1, 0, 1, 0},
 {"ok_raw_event_len_247_topic_255",     247, 5, 6, 7, 0, 1, 0, 1, 0, 1, 0},
 {"ok_null_event_name",                 0, 5, 6, 7, 0, 0, 0, 0, 0, 1, 4},
 /* wrong behaviour on the original (stay failing): raw topic longer than 255 characters is cut */
 {"spec_raw_event_len_248_topic_256",   248, 5, 6, 7, 0, 1, 0, 1, 0, 1, 0},
 {"spec_raw_event_len_255_topic_263",   255, 5, 6, 7, 0, 1, 0, 1, 0, 1, 0},
 /* ---- abort the original (run last, unforked) ---- */
 {"crash_null_handle",                  0, 5, 6, 7, 0, 0, 0, 0, 0, 1, 1},
 {"crash_null_sub_internal",            0, 5, 6, 7, 0, 0, 0, 0, 0, 1, 2},
 {"crash_null_sub",                     0, 5, 6, 7, 0, 0, 0, 0, 0, 1, 3},
 {"crash_null_event_subs",              0, 5, 6, 7, 0, 0, 0, 0, 0, 1, 5},
 {NULL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
};
