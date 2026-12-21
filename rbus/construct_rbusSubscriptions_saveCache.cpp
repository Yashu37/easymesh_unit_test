/*
 * TEST CASES / CONSTRUCTOR: construct_rbusSubscriptions_saveCache
 *
 * rbusSubscriptions_saveCache(subscriptions): writes "<tmpDir>/rbus_subs_<componentName>" from subscriptions->subList. An empty list removes the file. Otherwise the file is opened for
 * writing (a regular file owned by the caller, one link, not group / world writable, never a symlink; else nothing is written and the file stays as it was), truncated, and every
 * subscription is written as TLVs: listener string, eventName string (both strlen + 1), componentId, interval, duration, autoPublish, subscriptionId, rawData, hasFilter (int32 each) and
 * the filter when set.
 * Inputs crossed: 0 .. 3 subscriptions (filter or none, int extremes, 1 and 254 character names), the file before the call (none, old content, group / world writable, directory,
 * symlink), NULL subscriptions / tmpDir / componentName, a component name that makes the path longer than 256, NULL / empty / 300 character listener and event names, a NULL list item.
 * Expected (CORRECT behaviour): the file bytes are exactly the records of the subscriptions that loadCache can read back (non-empty listener and eventName of at most 254 characters: loadCache rejects a TLV of 256 bytes = strlen + NUL), in
 * order, created with mode 0600; a NULL list item is skipped and the others are still written; an empty list removes the file; a rejected file is left untouched.
 * spec_* rows are wrong behaviour of the original that does not abort: a NULL list item stops the loop after the file was truncated (all subscriptions lost), an empty or 300
 * character listener / eventName is written although loadCache rejects it (and then drops every record behind it), a component name that makes the path 256 characters or more is cut by
 * snprintf so another file is written.
 * (fixed copy: the crash_* rows are renamed reject_*: NULL subscriptions returns; a subscription without listener or eventName is left out of the cache, the others are written)
 * No array overflow / underflow in filePath[256] (snprintf is bounded). Rows named crash_* abort the original (NULL listener or eventName: strlen(NULL); NULL subscriptions): they run LAST
 * and UNFORKED.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define S0 {0,0,57,1000,2000,1,321,0,0}
/* {name, nsub, {sub: lk, ek, cid, interval, duration, autoPublish, sid, raw, filter}, pre, nulls, complen} */
ss_case_t ss_suite[] = {
 {"ok_one_sub",                         1, {S0,S0,S0}, 0, 0, 0},
 {"ok_three_subs",                      3, {{0,0,57,1000,2000,1,321,0,0},{3,2,58,0,0,0,322,1,0},{0,0,59,5,6,1,323,0,0}}, 0, 0, 0},
 {"ok_sub_with_filter",                 1, {{0,0,57,1000,2000,1,321,0,1},S0,S0}, 0, 0, 0},
 {"ok_two_subs_second_with_filter",     2, {S0,{0,0,58,1,2,0,322,1,1},S0}, 0, 0, 0},
 {"ok_raw_data",                        1, {{0,0,57,1000,2000,1,321,1,0},S0,S0}, 0, 0, 0},
 {"ok_auto_publish_off",                1, {{0,0,57,1000,2000,0,321,0,0},S0,S0}, 0, 0, 0},
 {"ok_negative_values",                 1, {{0,0,57,-1,-1,1,321,0,0},S0,S0}, 0, 0, 0},
 {"ok_int_extremes",                    1, {{0,0,2147483647,-2147483647,2147483647,1,-1,0,0},S0,S0}, 0, 0, 0},
 {"ok_listener_254",                    1, {{3,0,57,1,2,1,321,0,0},S0,S0}, 0, 0, 0},
 {"ok_event_254",                       1, {{0,2,57,1,2,1,321,0,0},S0,S0}, 0, 0, 0},
 {"ok_empty_list_no_file",              0, {S0,S0,S0}, 0, 0, 0},
 {"ok_empty_list_removes_file",         0, {S0,S0,S0}, 1, 0, 0},
 {"ok_empty_list_removes_group_writable",0, {S0,S0,S0}, 2, 0, 0},
 {"ok_empty_list_removes_symlink",      0, {S0,S0,S0}, 4, 0, 0},
 {"ok_empty_list_removes_directory",    0, {S0,S0,S0}, 3, 0, 0},
 {"ok_overwrites_old_content",          1, {S0,S0,S0}, 1, 0, 0},
 {"ok_overwrites_old_content_three",    3, {S0,{0,0,58,1,2,0,322,1,1},S0}, 1, 0, 0},
 {"ok_group_writable_file_untouched",   1, {S0,S0,S0}, 2, 0, 0},
 {"ok_world_writable_file_untouched",   1, {S0,S0,S0}, 5, 0, 0},
 {"ok_symlink_untouched",               1, {S0,S0,S0}, 4, 0, 0},
 {"ok_directory_untouched",             1, {S0,S0,S0}, 3, 0, 0},
 {"ok_null_tmp_dir",                    1, {S0,S0,S0}, 0, 2, 0},
 {"ok_null_component_name",             1, {S0,S0,S0}, 0, 3, 0},
 {"ok_component_name_100",              1, {S0,S0,S0}, 0, 0, 100},
 /* wrong behaviour on the original (stay failing) */
 {"spec_null_item_first",               2, {{5,0,0,0,0,0,0,0,0},S0,S0}, 0, 0, 0},
 {"spec_null_item_second",              3, {S0,{5,0,0,0,0,0,0,0,0},{0,0,59,5,6,1,323,0,0}}, 0, 0, 0},
 {"spec_listener_300_written",          2, {{4,0,57,1,2,1,321,0,0},S0,S0}, 0, 0, 0},
 {"spec_event_300_written",             2, {{0,3,57,1,2,1,321,0,0},S0,S0}, 0, 0, 0},
 {"spec_listener_empty_written",        2, {{2,0,57,1,2,1,321,0,0},S0,S0}, 0, 0, 0},
 {"spec_event_empty_written",           2, {{0,4,57,1,2,1,321,0,0},S0,S0}, 0, 0, 0},
 {"spec_component_name_path_cut",       1, {S0,S0,S0}, 0, 0, 240},
 /* ---- abort the original (run last, unforked) ---- */
 {"reject_null_subscriptions",           1, {S0,S0,S0}, 0, 1, 0},
 {"reject_null_listener",                1, {{1,0,57,1,2,1,321,0,0},S0,S0}, 0, 0, 0},
 {"reject_null_event_name",              1, {{0,1,57,1,2,1,321,0,0},S0,S0}, 0, 0, 0},
 {"reject_null_listener_second",         2, {S0,{1,0,58,1,2,1,322,0,0},S0}, 0, 0, 0},
 {NULL, 0, {S0,S0,S0}, 0, 0, 0}
};
