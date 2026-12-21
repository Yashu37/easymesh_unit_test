/*
 * TEST CASES / CONSTRUCTOR: construct_rbusAsyncSubscribeRetrier_DetermineNextSendTime
 *
 * rbusAsyncSubscribeRetrier_DetermineNextSendTime(&nextSendTime): sets nextSendTime to now + 61 s (RBUS_SUBSCRIBE_MAXWAIT + 1000), then lowers it to the earliest nextRetryTime in the
 * retrier queue; returns 0 for an empty queue, 1 when the earliest time is not after now (requests are due), otherwise 0. It logs every time it handles with rtTime_ToString into the
 * local tbuff[200].
 * Inputs crossed: queue of 0 .. 3 items; item times far in the past (1 h, 10 s, 1 s), near future (1 s, 30 s, 60 s: before the 61 s limit), far future (120 s, 1 h), epoch 0, year
 * 9999, in every order; a time whose tv_sec makes localtime() fail; a NULL queue item; a NULL nextSendTime pointer.
 * Expected (CORRECT behaviour): returns 1 iff the earliest item is due (<= now); nextSendTime is the earliest item time when it is before now + 61 s, otherwise now + 61 s (within
 * the time the call took); an item that cannot be formatted (localtime fails) or a NULL item does not stop the function; a NULL nextSendTime returns 0.
 * (fixed copy: the crash_* rows are renamed reject_*: rtTime_ToString prints "??:??:??.uuuuuu" when localtime fails, a NULL queue item is skipped, a NULL nextSendTime returns 0)
 * No array overflow in tbuff[200]: "%.2d:%.2d:%.2d.%.6ld" is at most 3 * 11 + 3 + 21 characters. IMPORTANT: none. Rows named crash_* abort the original: they run LAST and
 * UNFORKED. Crash cause: localtime() returns NULL for a tv_sec whose year does not fit an int and rtTime_ToString (called on every item for the log) dereferences it unchecked.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define N {0,0}
/* {name, nitems, {item: kind, off_ms}, null_out} */
dnst_case_t dnst_suite[] = {
 {"ok_empty_queue",                       0, {N,N,N}, 0},
 {"ok_one_item_past_1h",                  1, {{0,-3600000},N,N}, 0},
 {"ok_one_item_past_10s",                 1, {{0,-10000},N,N}, 0},
 {"ok_one_item_past_1s",                  1, {{0,-1000},N,N}, 0},
 {"ok_one_item_future_1s",                1, {{0,1000},N,N}, 0},
 {"ok_one_item_future_30s",               1, {{0,30000},N,N}, 0},
 {"ok_one_item_future_60s",               1, {{0,60000},N,N}, 0},
 {"ok_one_item_future_120s",              1, {{0,120000},N,N}, 0},
 {"ok_one_item_future_1h",                1, {{0,3600000},N,N}, 0},
 {"ok_two_items_past_then_future",        2, {{0,-1000},{0,30000},N}, 0},
 {"ok_two_items_future_then_past",        2, {{0,30000},{0,-1000},N}, 0},
 {"ok_two_items_both_future_ascending",   2, {{0,1000},{0,30000},N}, 0},
 {"ok_two_items_both_future_descending",  2, {{0,30000},{0,1000},N}, 0},
 {"ok_two_items_both_past",               2, {{0,-1000},{0,-10000},N}, 0},
 {"ok_two_items_both_far_future",         2, {{0,120000},{0,3600000},N}, 0},
 {"ok_three_items_min_first",             3, {{0,1000},{0,30000},{0,120000}}, 0},
 {"ok_three_items_min_middle",            3, {{0,30000},{0,1000},{0,120000}}, 0},
 {"ok_three_items_min_last",              3, {{0,120000},{0,30000},{0,1000}}, 0},
 {"ok_three_items_past_in_middle",        3, {{0,30000},{0,-10000},{0,1000}}, 0},
 {"ok_three_items_all_past",              3, {{0,-1000},{0,-2000},{0,-3000}}, 0},
 {"ok_three_items_all_future_beyond_limit",3, {{0,120000},{0,180000},{0,3600000}}, 0},
 {"ok_item_epoch",                        1, {{6,0},N,N}, 0},
 {"ok_item_year_9999",                    1, {{7,0},N,N}, 0},
 {"ok_item_year_9999_with_due_item",      2, {{7,0},{0,-1000},N}, 0},
 {"ok_item_epoch_and_future",             2, {{0,30000},{6,0},N}, 0},
 /* abort the original (run last, unforked) */
 {"reject_item_time_localtime_fails",      1, {{1,0},N,N}, 0},
 {"reject_item_time_min_localtime_fails",  1, {{2,0},N,N}, 0},
 {"reject_second_item_localtime_fails",    2, {{0,1000},{1,0},N}, 0},
 {"reject_null_list_item",                 1, {{3,0},N,N}, 0},
 {"reject_null_list_item_then_due_item",   2, {{3,0},{0,-1000},N}, 0},
 {"reject_due_item_then_null_item",        2, {{0,-1000},{3,0},N}, 0},
 {"reject_null_next_send_time",            1, {{0,1000},N,N}, 1},
 {"reject_null_next_send_time_empty_queue",0, {N,N,N}, 1},
 {NULL, 0, {N,N,N}, 0}
};
