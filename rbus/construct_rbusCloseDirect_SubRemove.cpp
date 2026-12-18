/*
 * TEST CASES / CONSTRUCTOR: construct_rbusCloseDirect_SubRemove
 *
 * rbusCloseDirect_SubRemove(handle, eventSubs, eventName): for every RAW DATA subscription whose sub->eventName equals eventName it removes the private listener on
 * "<name>" (direct connection), switches handle->m_connection to handle->m_connectionParent, and adds the normal listener on "rawdata.<name>" (userData = the sub).
 * Topics are built with snprintf(sizeof 256): longer names are cut to 255 characters. The result is the result of the LAST AddListener call (a RemovePrivateListener
 * failure is only a warning); SUCCESS when nothing matched. A non-raw subscription is not touched.
 * Entry kinds: 1 = matching name (raw = rawData flag, id = subscriptionId), 2 = another name, 3 = sub NULL, 4 = sub->eventName NULL, 5 = NULL vector item.
 * Inputs crossed: 0 / 1 / 2 / 3 entries, raw and non-raw, RemovePrivateListener / AddListener failing, name length 1 / 10 / 247 / 248 / 249 / 255 / 256 / 300 / 1000
 * (the topic prefix "rawdata." is 8 characters), NULL eventName / eventSubs / handle, bad entries.
 * Expected (CORRECT behaviour): the calls above in order with the 255-character cut topics, the handle left on the parent connection after the first match; a NULL
 * eventName or handle -> RBUS_ERROR_INVALID_INPUT and no call; an entry without sub / eventName is skipped.
 * No array overflow / underflow: snprintf is bounded and memset uses strlen of a terminated array. Rows named reject_* aborted the original (NULL eventName, NULL
 * handle, NULL sub / eventName inside an entry); they pass with fixes 1-2.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define E0 {0, 0, 0}
#define M(raw, id) {1, raw, id}
#define O(id) {2, 0, id}
/* {name, {e0, e1, e2}, nlen, rm_rc, add_rc, kind} */
rcd_case_t rbusCloseDirect_SubRemove_suite[] = {
 {"ok_empty_vector",                  {E0, E0, E0}, 10, 0, 0, 0},
 {"ok_no_match",                      {O(1), O(2), E0}, 10, 0, 0, 0},
 {"ok_match_nonraw_untouched",        {M(0, 7), E0, E0}, 10, 0, 0, 0},
 {"ok_match_raw",                     {M(1, 9), E0, E0}, 10, 0, 0, 0},
 {"ok_match_raw_remove_fails",        {M(1, 9), E0, E0}, 10, 6, 0, 0},
 {"ok_match_raw_add_fails",           {M(1, 9), E0, E0}, 10, 0, 5, 0},
 {"ok_match_raw_both_fail",           {M(1, 9), E0, E0}, 10, 6, 5, 0},
 {"ok_two_raw_matches",               {M(1, 1), M(1, 2), E0}, 10, 0, 0, 0},
 {"ok_raw_then_nonraw",               {M(1, 1), M(0, 2), E0}, 10, 0, 0, 0},
 {"ok_match_among_others",            {O(1), M(1, 2), O(3)}, 10, 0, 0, 0},
 {"ok_null_vector_item_skipped",      {{5, 0, 0}, M(1, 2), E0}, 10, 0, 0, 0},
 {"ok_name_len_1",                    {M(1, 3), E0, E0}, 1, 0, 0, 0},
 {"ok_name_len_247_topic_fits",       {M(1, 3), E0, E0}, 247, 0, 0, 0},
 {"ok_name_len_248_topic_255",        {M(1, 3), E0, E0}, 248, 0, 0, 0},
 {"ok_name_len_249_topic_cut",        {M(1, 3), E0, E0}, 249, 0, 0, 0},
 {"ok_name_len_255",                  {M(1, 3), E0, E0}, 255, 0, 0, 0},
 {"ok_name_len_256",                  {M(1, 3), E0, E0}, 256, 0, 0, 0},
 {"ok_name_len_300",                  {M(1, 3), E0, E0}, 300, 0, 0, 0},
 {"ok_name_len_1000",                 {M(1, 3), E0, E0}, 1000, 0, 0, 0},
 {"ok_subscription_id_max",           {M(1, 4294967295u), E0, E0}, 250, 0, 0, 0},
 {"ok_null_event_subs_nothing_to_do", {E0, E0, E0}, 10, 0, 0, 2},
 /* ---- aborted the original, fixed ---- */
 {"reject_null_event_name",            {M(1, 1), E0, E0}, 10, 0, 0, 1},
 {"reject_null_event_name_nonraw",     {M(0, 1), O(2), E0}, 10, 0, 0, 1},
 {"reject_null_handle_raw_match",      {M(1, 1), E0, E0}, 10, 0, 0, 3},
 {"reject_null_handle_raw_second",     {O(1), M(1, 2), E0}, 10, 0, 0, 3},
 {"reject_entry_sub_null_first",       {{3, 0, 0}, M(1, 2), E0}, 10, 0, 0, 0},
 {"reject_entry_sub_null_last",        {M(1, 1), O(2), {3, 0, 0}}, 10, 0, 0, 0},
 {"reject_entry_event_name_null",      {{4, 0, 0}, M(1, 2), E0}, 10, 0, 0, 0},
 {NULL, {E0, E0, E0}, 0, 0, 0, 0}
};
