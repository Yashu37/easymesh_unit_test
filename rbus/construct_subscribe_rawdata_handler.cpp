/*
 * TEST CASES / CONSTRUCTOR: construct_subscribe_rawdata_handler
 *
 * _subscribe_rawdata_handler(handle, msg, userData): userData is the rbusEventSubscription_t the application registered. With a NULL userData nothing happens. Otherwise the
 * matching raw-data subscription is looked up in handle->eventSubs (event name, filter, interval, duration). When it is marked dirty the provider is unsubscribed
 * (_rbus_event_unsubscribe): DESTINATION_NOT_FOUND keeps it (and the event is still delivered); any other result removes it from eventSubs and the "rawdata.<event>" listener is
 * removed if one exists, the subscription is freed and the event is NOT delivered. Otherwise the subscription handler is called with (name = msg->topic, data, length).
 * Inputs crossed: no / matching / dirty subscription, unsubscribe results, listener present or not, handler set or NULL, data lengths 0 .. 1000, event names of 9 .. 255
 * characters ("rawdata." + name up to and over the 256 character limit), non matching subscription in the vector, NULL userData / msg / handle / eventSubs / event name.
 * Expected (CORRECT behaviour): the ordered calls (unsubscribe, listener lookup / removal, free of the subscription, handler call with its arguments) and the eventSubs content of
 * the reference in the runner; a NULL msg / handle is ignored, a NULL event name just skips the lookup (a NULL eventSubs already does: rtVector_Size(NULL) is 0). spec_* rows are wrong behaviour of the original, they stay
 * failing: after a dirty unsubscribe that succeeded and left no listener to remove, the removed subscription (wrapper, subscription, event name) is never freed (a leak); and a
 * raw topic of 256 characters or more is cut in rawDataTopic[256].
 * No array overflow / underflow: rawDataTopic[256] is written by snprintf. Rows named crash_* abort the original (NULL arguments): they run LAST and UNFORKED.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, evlen, insub, dirty, unsub_rc, haslist, handler, len, match_other, nulls} */
reh_case_t reh_suite[] = {
 {"ok_deliver_event",                       0, 1, 0, 0, 0, 1, 5, 0, 0},
 {"ok_deliver_no_subscription",             0, 0, 0, 0, 0, 1, 5, 0, 0},
 {"ok_deliver_len_0",                       0, 1, 0, 0, 0, 1, 0, 0, 0},
 {"ok_deliver_len_1000",                    0, 1, 0, 0, 0, 1, 1000, 0, 0},
 {"ok_handler_null",                        0, 1, 0, 0, 0, 0, 5, 0, 0},
 {"ok_user_data_null",                      0, 1, 1, 0, 1, 1, 5, 0, 1},
 {"ok_other_subscription_not_matching",     0, 0, 1, 0, 1, 1, 5, 1, 0},
 {"ok_dirty_not_found_keeps_and_delivers",  0, 1, 1, 5, 1, 1, 5, 0, 0},
 {"ok_dirty_unsub_ok_listener_removed",     0, 1, 1, 0, 1, 1, 5, 0, 0},
 {"ok_dirty_unsub_ok_listener_other_sub_kept", 0, 1, 1, 0, 1, 1, 5, 1, 0},
 {"ok_dirty_event_len_240_topic_248",       240, 1, 1, 0, 1, 1, 5, 0, 0},
 {"ok_null_event_subs_delivers",           0, 1, 0, 0, 0, 1, 5, 0, 4},
 {"ok_dirty_event_len_247_topic_255",       247, 1, 1, 0, 1, 1, 5, 0, 0},
 {"ok_deliver_event_len_255",               255, 1, 0, 0, 0, 1, 5, 0, 0},
 /* wrong behaviour on the original (stay failing) */
 {"spec_dirty_unsub_ok_no_listener_leaks",  0, 1, 1, 0, 0, 1, 5, 0, 0},
 {"spec_dirty_event_len_248_topic_cut",     248, 1, 1, 0, 1, 1, 5, 0, 0},
 {"spec_dirty_event_len_255_topic_cut",     255, 1, 1, 0, 1, 1, 5, 0, 0},
 /* ---- abort the original (run last, unforked) ---- */
 {"crash_null_msg",                         0, 1, 0, 0, 0, 1, 5, 0, 2},
 {"crash_null_handle",                      0, 1, 0, 0, 0, 1, 5, 0, 3},
 
 {"crash_null_event_name",                  0, 1, 0, 0, 0, 1, 5, 0, 5},
 {NULL, 0, 0, 0, 0, 0, 0, 0, 0, 0}
};
