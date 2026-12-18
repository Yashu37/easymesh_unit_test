/*
 * TEST CASES / CONSTRUCTOR: construct_rbusOpenDirect_SubAdd
 *
 * rbusOpenDirect_SubAdd(handle, eventSubs, eventName): for every subscription whose sub->eventName equals eventName it builds a topic into the local
 * rawDataTopic[256] ("rawdata.<name>" for a raw data subscription, "<id>.<name>"), removes the listener when rbusMessage_HasListener(topic) is true, and for a raw data
 * subscription adds the private listener on "<name>" (userData = the sub). Every topic is built with snprintf(sizeof 256): longer names are cut to 255 characters.
 * Entry kinds: 1 = matching name (raw = rawData flag, id = subscriptionId), 2 = another name, 3 = sub NULL, 4 = sub->eventName NULL, 5 = NULL vector item.
 * Inputs crossed: 0 / 1 / 2 / 3 entries, raw and non-raw, listener present / absent, RemoveListener / AddPrivateListener failing, name length 1 / 10 / 247 / 248 / 249 / 255 / 256 /
 * 300 / 1000 (the topic prefix "rawdata." is 8 characters), NULL eventName / eventSubs / handle, bad entries.
 * Expected (CORRECT behaviour): the calls above in order with the 255-character cut topics; the return value is the result of the LAST AddPrivateListener call (success when
 * none was made: a RemoveListener failure is only a warning); a NULL eventName or handle -> RBUS_ERROR_INVALID_INPUT and no call; an entry without sub / eventName is skipped.
 * No array overflow / underflow: snprintf is bounded and memset uses strlen of a terminated array. Rows named reject_* aborted the original (NULL arguments, NULL sub /
 * eventName inside an entry); they pass with fixes 1-2. spec_* rows return the failed RemoveListener of a non-raw subscription as the function result.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rbusOpenDirect_SubAdd.h"

#define E0 {0, 0, 0}
#define M(raw, id) {1, raw, id}
#define O(id) {2, 0, id}
/* {name, {e0, e1, e2}, nlen, has, rm_rc, add_rc, kind} */
rod_case_t rbusOpenDirect_SubAdd_suite[] = {
 {"ok_empty_vector",                 {E0, E0, E0}, 10, 0, 0, 0, 0},
 {"ok_no_match",                     {O(1), O(2), E0}, 10, 1, 0, 0, 0},
 {"ok_match_nonraw_no_listener",     {M(0, 7), E0, E0}, 10, 0, 0, 0, 0},
 {"ok_match_nonraw_listener_removed", {M(0, 7), E0, E0}, 10, 1, 0, 0, 0},
 {"ok_match_raw_no_listener_adds",   {M(1, 9), E0, E0}, 10, 0, 0, 0, 0},
 {"ok_match_raw_listener_swap",      {M(1, 9), E0, E0}, 10, 1, 0, 0, 0},
 {"ok_match_raw_add_fails",          {M(1, 9), E0, E0}, 10, 0, 0, 5, 0},
 {"ok_match_raw_remove_ok_add_fails", {M(1, 9), E0, E0}, 10, 1, 0, 5, 0},
 {"ok_match_raw_remove_fails_add_ok", {M(1, 9), E0, E0}, 10, 1, 6, 0, 0},
 {"ok_two_matches_raw",              {M(1, 1), M(1, 2), E0}, 10, 1, 0, 0, 0},
 {"ok_match_among_others",           {O(1), M(1, 2), O(3)}, 10, 0, 0, 0, 0},
 {"ok_raw_add_fails_then_nonraw",     {M(1, 1), M(0, 2), E0}, 10, 0, 0, 5, 0},
 {"ok_null_vector_item_skipped",     {{5, 0, 0}, M(1, 2), E0}, 10, 0, 0, 0, 0},
 {"ok_name_len_1",                   {M(1, 3), E0, E0}, 1, 1, 0, 0, 0},
 {"ok_name_len_247_topic_fits",      {M(1, 3), E0, E0}, 247, 1, 0, 0, 0},
 {"ok_name_len_248_topic_255",       {M(1, 3), E0, E0}, 248, 1, 0, 0, 0},
 {"ok_name_len_249_topic_cut",       {M(1, 3), E0, E0}, 249, 1, 0, 0, 0},
 {"ok_name_len_255",                 {M(1, 3), E0, E0}, 255, 1, 0, 0, 0},
 {"ok_name_len_256",                 {M(1, 3), E0, E0}, 256, 1, 0, 0, 0},
 {"ok_name_len_300",                 {M(1, 3), E0, E0}, 300, 1, 0, 0, 0},
 {"ok_name_len_1000",                {M(1, 3), E0, E0}, 1000, 1, 0, 0, 0},
 {"ok_name_len_300_nonraw",          {M(0, 12345), E0, E0}, 300, 1, 0, 0, 0},
 {"ok_subscription_id_max",          {M(0, 4294967295u), E0, E0}, 250, 1, 0, 0, 0},
 {"ok_null_event_subs_nothing_to_do", {E0, E0, E0}, 10, 0, 0, 0, 2},
 /* ---- wrong behaviour on the original ---- */
 {"spec_remove_fails_nonraw_returned", {M(0, 7), E0, E0}, 10, 1, 6, 0, 0},
 {"spec_remove_fails_then_second_nonraw", {M(0, 7), M(0, 8), E0}, 10, 1, 6, 0, 0},
 /* ---- aborted the original, fixed ---- */
 {"reject_null_event_name",           {M(1, 1), E0, E0}, 10, 0, 0, 0, 1},
 {"reject_null_event_name_nonraw",    {M(0, 1), O(2), E0}, 10, 0, 0, 0, 1},
 {"reject_null_handle_match",         {M(1, 1), E0, E0}, 10, 0, 0, 0, 3},
 {"reject_null_handle_match_listener", {M(0, 1), E0, E0}, 10, 1, 0, 0, 3},
 {"reject_entry_sub_null_first",      {{3, 0, 0}, M(1, 2), E0}, 10, 0, 0, 0, 0},
 {"reject_entry_sub_null_last",       {M(1, 1), O(2), {3, 0, 0}}, 10, 0, 0, 0, 0},
 {"reject_entry_event_name_null",     {{4, 0, 0}, M(1, 2), E0}, 10, 0, 0, 0, 0},
 {NULL, {E0, E0, E0}, 0, 0, 0, 0, 0}
};
