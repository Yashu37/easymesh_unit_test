/*
 * TEST CASES / CONSTRUCTOR: construct_rbusEvent_PublishRawData  (current upstream develop code)
 *
 * rbusEvent_PublishRawData(handle, eventData{name, rawData, rawDataLen}): NULL handle / eventData is INVALID_INPUT, a non-regular handle INVALID_HANDLE. The event element is looked up
 * (none -> ELEMENT_DOES_NOT_EXIST; no subscriber list -> NOSUBSCRIBERS). Otherwise the data is sent ONCE on the topic "rawdata.<name>" (rbus_sendData; a failure only warns) and
 * the result is SUCCESS. The subscribers of the element are NOT walked any more (they are poisoned in the runner: a touch would abort).
 * Inputs crossed: 0 .. 4 subscribers of the kinds raw / not raw / NULL entry / NULL eventName / NULL listener (none may matter), element missing / without list / handle without root,
 * data length 0, 1, 64, 4096, name length 9 .. 255 (topic "rawdata." + name up to and over 256), failing send, direct handle, NULL handle / eventData / name.
 * Expected (CORRECT behaviour): the return code and the ordered calls (lookup, then one send with the FULL topic and the same data) of the reference in the runner.
 * spec_* rows are wrong behaviour of the original: a topic of 256 characters or more is cut in rawDataTopic[256] and the data goes to the cut topic. No array overflow / underflow
 * (snprintf is bounded). The row named crash_* aborts the original (a NULL eventData->name faults in the element lookup strdup): it runs LAST and UNFORKED.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, nsubs, {kind}, elem, evlen, datalen, send_rc, htype, nulls} */
rpd_case_t rpd_suite[] = {
 {"ok_one_raw_subscriber",                   1, {0,0,0,0}, 1, 0, 64, 0, 0, 0},
 {"ok_three_raw_subscribers",                3, {0,0,0,0}, 1, 0, 64, 0, 0, 0},
 {"ok_non_raw_subscribers",                  2, {1,1,0,0}, 1, 0, 64, 0, 0, 0},
 {"ok_four_subscribers_mixed",               4, {0,1,0,1}, 1, 0, 64, 0, 0, 0},
 {"ok_null_subscriber_entry_not_touched",    2, {2,0,0,0}, 1, 0, 64, 0, 0, 0},
 {"ok_null_subscriber_entry_after_good",     3, {0,2,0,0}, 1, 0, 64, 0, 0, 0},
 {"ok_null_event_name_subscriber",           2, {3,0,0,0}, 1, 0, 64, 0, 0, 0},
 {"ok_null_listener_subscriber",             2, {4,0,0,0}, 1, 0, 64, 0, 0, 0},
 {"ok_send_fails_still_success",             2, {0,0,0,0}, 1, 0, 64, 7, 0, 0},
 {"ok_no_subscribers_in_list",               0, {0,0,0,0}, 1, 0, 64, 0, 0, 0},
 {"ok_data_len_0",                           2, {0,0,0,0}, 1, 0, 0, 0, 0, 0},
 {"ok_data_len_1",                           1, {0,0,0,0}, 1, 0, 1, 0, 0, 0},
 {"ok_data_len_4096",                        2, {0,0,0,0}, 1, 0, 4096, 0, 0, 0},
 {"ok_element_not_found",                    1, {0,0,0,0}, 0, 0, 64, 0, 0, 0},
 {"ok_element_without_list",                 1, {0,0,0,0}, 2, 0, 64, 0, 0, 0},
 {"ok_no_element_root",                      1, {0,0,0,0}, 3, 0, 64, 0, 0, 0},
 {"ok_event_len_247_topic_255",              2, {0,0,0,0}, 1, 247, 64, 0, 0, 0},
 {"ok_direct_handle",                        1, {0,0,0,0}, 1, 0, 64, 0, 1, 0},
 {"ok_null_handle",                          1, {0,0,0,0}, 1, 0, 64, 0, 0, 1},
 {"ok_null_event_data",                      1, {0,0,0,0}, 1, 0, 64, 0, 0, 2},
 /* wrong behaviour on the original (stay failing) */
 {"spec_event_len_248_topic_256",            2, {0,0,0,0}, 1, 248, 64, 0, 0, 0},
 {"spec_event_len_255_topic_263",            1, {0,0,0,0}, 1, 255, 64, 0, 0, 0},
 /* ---- abort the original (run last, unforked) ---- */
 {"crash_null_event_name",                   1, {0,0,0,0}, 1, 0, 64, 0, 0, 3},
 {NULL, 0, {0,0,0,0}, 0, 0, 0, 0, 0, 0}
};
