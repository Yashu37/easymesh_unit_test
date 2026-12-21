/*
 * TEST CASES / CONSTRUCTOR: construct_rbusSubscriptions_loadCache
 *
 * rbusSubscriptions_loadCache(subscriptions): NULL subscriptions returns. Opens "<tmpDir>/rbus_subs_<componentName>" (a regular file owned by the caller, one link, not group / world
 * writable, never a symlink, otherwise ignored and left in place), reads it whole and parses records of TLVs: listener (string, 1 .. 255 bytes), eventName (string, 1 .. 255), componentId,
 * interval, duration, autoPublish, subscriptionId, rawData, hasFilter (each int32) and the filter when hasFilter. A record whose listener process is gone, or whose
 * /tmp/.rbus/<pid>_<componentId> file is missing, is dropped (the cache is saved again after the loop); every other record is appended to subscriptions->subList. A missing file does nothing; an
 * empty or malformed file is removed (records parsed before the bad one stay loaded).
 * Inputs crossed: 1 .. 3 records (listener kinds live / dead / no pid / live without /tmp/.rbus file / multi-dot, event names 1, 254 and 255 characters (a TLV of 256 bytes = strlen 255 + NUL is rejected), filter or none, int extremes), file modes
 * (missing, empty, directory, group- and world-writable, symlink, garbage), every TLV corrupted in turn (types, lengths 0 / 256 / beyond the file, trailing bytes, truncation by 1 .. 20 bytes),
 * NULL subscriptions / tmpDir / componentName, a component name that makes the path 256 characters or more, a listener whose first byte is NUL.
 * Expected (CORRECT behaviour): the loaded list, the file and the number of saves written by the strict reference parser in the runner: a TLV is accepted only when its type AND length are
 * right and it lies inside the file, a listener / eventName must be a non-empty string.
 * spec_* rows are wrong behaviour of the original that does not abort: the integer TLV check is `type != RBUS_INT32 && length != 4` (a TLV with ONE wrong of the two is accepted), and a
 * component name that makes the path 256 characters or more is cut by snprintf so another (missing) file is opened.
 * (fixed copy: the crash_* rows are renamed reject_*; a listener whose first byte is NUL makes the cache corrupted: file removed, nothing loaded)
 * No array overflow / underflow in filePath[256] / filename[256] (snprintf is bounded). IMPORTANT: a listener whose first byte is NUL is an empty C string; rbusSubscriptions_getListenerPid then
 * starts at listener[strlen - 1] = listener[-1], one byte BEFORE the heap block, and walks backwards until it finds a '.' (buffer underflow). Rows named crash_* abort the original: they run
 * LAST and UNFORKED.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define R0 {0,12,57,1000,2000,1,321,0,0}
/* {name, nrec, {rec: lk, elen, cid, interval, duration, autoPublish, sid, raw, hasFilter}, fmode, corrupt, cidx, trunc, nulls, complen} */
ls_case_t ls_suite[] = {
 {"ok_one_record",                          1, {R0,R0,R0}, 0, 0, 0, 0, 0, 0},
 {"ok_three_records",                       3, {{0,12,57,1000,2000,1,321,0,0},{0,20,58,0,0,0,322,1,0},{0,30,59,5,6,1,323,0,0}}, 0, 0, 0, 0, 0, 0},
 {"ok_record_with_filter",                  1, {{0,12,57,1000,2000,1,321,0,1},R0,R0}, 0, 0, 0, 0, 0, 0},
 {"ok_two_records_second_with_filter",      2, {R0,{0,15,58,1,2,0,322,1,1},R0}, 0, 0, 0, 0, 0, 0},
 {"ok_raw_data_record",                     1, {{0,12,57,1000,2000,1,321,1,0},R0,R0}, 0, 0, 0, 0, 0, 0},
 {"ok_auto_publish_off",                    1, {{0,12,57,1000,2000,0,321,0,0},R0,R0}, 0, 0, 0, 0, 0, 0},
 {"ok_event_len_1",                         1, {{0,1,57,1000,2000,1,321,0,0},R0,R0}, 0, 0, 0, 0, 0, 0},
 {"ok_event_len_254",                       1, {{0,254,57,1000,2000,1,321,0,0},R0,R0}, 0, 0, 0, 0, 0, 0},
 {"ok_event_len_255_rejected",              1, {{0,255,57,1000,2000,1,321,0,0},R0,R0}, 0, 0, 0, 0, 0, 0},
 {"ok_negative_values",                     1, {{0,12,57,-1,-1,1,321,0,0},R0,R0}, 0, 0, 0, 0, 0, 0},
 {"ok_int_extremes",                        1, {{0,12,2147483647,-2147483647,2147483647,1,-1,0,0},R0,R0}, 0, 0, 0, 0, 0, 0},
 {"ok_listener_multi_dot",                  1, {{6,12,57,1000,2000,1,321,0,0},R0,R0}, 0, 0, 0, 0, 0, 0},
 {"ok_dead_listener_dropped",               1, {{1,12,57,1000,2000,1,321,0,0},R0,R0}, 0, 0, 0, 0, 0, 0},
 {"ok_first_dead_second_live",              2, {{1,12,57,1,1,1,321,0,0},{0,12,58,2,2,1,322,0,0},R0}, 0, 0, 0, 0, 0, 0},
 {"ok_live_then_dead",                      2, {{0,12,57,1,1,1,321,0,0},{1,12,58,2,2,1,322,0,0},R0}, 0, 0, 0, 0, 0, 0},
 {"ok_listener_without_pid_dropped",        1, {{2,12,57,1000,2000,1,321,0,0},R0,R0}, 0, 0, 0, 0, 0, 0},
 {"ok_live_without_tmp_rbus_file_dropped",  1, {{4,12,57,1000,2000,1,321,0,0},R0,R0}, 0, 0, 0, 0, 0, 0},
 {"ok_all_three_dropped",                   3, {{1,12,57,1,1,1,321,0,0},{4,12,58,2,2,1,322,0,0},{2,12,59,3,3,1,323,0,0}}, 0, 0, 0, 0, 0, 0},
 {"ok_file_missing",                        1, {R0,R0,R0}, 1, 0, 0, 0, 0, 0},
 {"ok_file_empty",                          1, {R0,R0,R0}, 2, 0, 0, 0, 0, 0},
 {"ok_file_is_directory",                   1, {R0,R0,R0}, 3, 0, 0, 0, 0, 0},
 {"ok_file_group_writable",                 1, {R0,R0,R0}, 4, 0, 0, 0, 0, 0},
 {"ok_file_world_writable",                 1, {R0,R0,R0}, 7, 0, 0, 0, 0, 0},
 {"ok_file_is_symlink",                     1, {R0,R0,R0}, 5, 0, 0, 0, 0, 0},
 {"ok_garbage_file",                        1, {R0,R0,R0}, 6, 0, 0, 0, 0, 0},
 {"ok_null_subscriptions",                  1, {R0,R0,R0}, 0, 0, 0, 0, 1, 0},
 {"ok_null_tmp_dir",                        1, {R0,R0,R0}, 0, 0, 0, 0, 2, 0},
 {"ok_null_component_name",                 1, {R0,R0,R0}, 0, 0, 0, 0, 3, 0},
 {"ok_listener_type_wrong",                 1, {R0,R0,R0}, 0, 1, 0, 0, 0, 0},
 {"ok_listener_len_0",                      1, {R0,R0,R0}, 0, 2, 0, 0, 0, 0},
 {"ok_listener_len_256",                    1, {R0,R0,R0}, 0, 3, 0, 0, 0, 0},
 {"ok_listener_len_beyond_file",            1, {R0,R0,R0}, 0, 4, 0, 0, 0, 0},
 {"ok_event_len_0",                         1, {R0,R0,R0}, 0, 5, 0, 0, 0, 0},
 {"ok_event_len_256",                       1, {R0,R0,R0}, 0, 6, 0, 0, 0, 0},
 {"ok_event_type_wrong",                    1, {R0,R0,R0}, 0, 7, 0, 0, 0, 0},
 {"ok_int_type_and_length_wrong",           1, {R0,R0,R0}, 0, 8, 0, 0, 0, 0},
 {"ok_good_record_then_bad_second",         2, {R0,{0,12,58,1,2,0,322,0,0},R0}, 0, 1, 1, 0, 0, 0},
 {"ok_two_good_then_bad_third",             3, {R0,{0,12,58,1,2,0,322,0,0},{0,12,59,3,4,0,323,0,0}}, 0, 5, 2, 0, 0, 0},
 {"ok_trailing_3_bytes",                    1, {R0,R0,R0}, 0, 11, 0, 0, 0, 0},
 {"ok_trailing_1_byte",                     1, {R0,R0,R0}, 0, 12, 0, 0, 0, 0},
 {"ok_truncated_by_1",                      1, {R0,R0,R0}, 0, 0, 0, 1, 0, 0},
 {"ok_truncated_by_4",                      1, {R0,R0,R0}, 0, 0, 0, 4, 0, 0},
 {"ok_truncated_by_20",                     1, {R0,R0,R0}, 0, 0, 0, 20, 0, 0},
 {"ok_second_record_truncated",             2, {R0,{0,12,58,1,2,0,322,0,0},R0}, 0, 0, 0, 6, 0, 0},
 /* wrong behaviour on the original (stay failing) */
 {"spec_int_length_wrong_type_ok",          1, {R0,R0,R0}, 0, 9, 0, 0, 0, 0},
 {"spec_int_type_wrong_length_ok",          1, {R0,R0,R0}, 0, 10, 0, 0, 0, 0},
 {"spec_component_name_path_cut",           1, {R0,R0,R0}, 0, 0, 0, 0, 0, 240},
 /* ---- abort the original (run last, unforked) ---- */
 {"reject_listener_first_byte_nul",          1, {{3,12,57,1000,2000,1,321,0,0},R0,R0}, 0, 0, 0, 0, 0, 0},
 {"reject_listener_first_byte_nul_second",   2, {R0,{3,12,58,1,2,0,322,0,0},R0}, 0, 0, 0, 0, 0, 0},
 {"reject_listener_nul_then_text",             1, {{5,12,57,1000,2000,1,321,0,0},R0,R0}, 0, 0, 0, 0, 0, 0},
 {NULL, 0, {R0,R0,R0}, 0, 0, 0, 0, 0, 0}
};
