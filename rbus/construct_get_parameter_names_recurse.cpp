/*
 * TEST CASES / CONSTRUCTOR: construct_get_parameter_names_recurse
 *
 * _get_parameter_names_recurse(handle, el, count, response, requestedDepth, currentDepth, syncTables): lists the element tree below el. requestedDepth >= 0 lists every element
 * down to that depth, a negative value only the elements at exactly that depth. With count set it only counts; with response set it appends, per element, the name (objects and tables
 * get a trailing ".", cut to 255 characters by objectName[256]), the type and the access bits (get / set / add row / remove row / subscribe / invoke; a table row always get + set);
 * with neither it only walks. Tables are synchronised first when syncTables is set; a child table with a getHandler and the "{i}" row template of a table are not listed.
 * Element tree used by every case: Device { Prop (get+set), RO (get), Ev (event, subscribe), Meth (method), Obj { Q (get) }, Tbl (add+remove row, sync) { 1 { P }, 2 { P }, {i} { P } },
 * TG (table with getHandler) }, optionally + LongObj / LongProp whose names are lpad characters long.
 * Inputs crossed: every start element, depth 0 / 1 / 2 / 3 / large / -1 / -2 / -3, response / count / none, sync on / off, long names 253 .. 1000 characters, NULL element.
 * Expected (CORRECT behaviour): the reference walk in the runner (names, types, access bits, order, count, sync calls); a NULL element lists nothing and is not dereferenced.
 * No array overflow / underflow: objectName[256] is written by snprintf only. Rows named reject_* aborted the original (NULL element); they pass with fix 1.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, start, depth, mode, sync, lpad} */
gpn_case_t gpn_suite[] = {
 {"ok_device_depth0_response",       0, 0, 0, 1, 0},
 {"ok_device_depth1_response",       0, 1, 0, 1, 0},
 {"ok_device_depth2_response",       0, 2, 0, 1, 0},
 {"ok_device_depth3_response",       0, 3, 0, 1, 0},
 {"ok_device_depth_large_response",  0, 100, 0, 1, 0},
 {"ok_device_depth_int_max",         0, 2147483647, 0, 1, 0},
 {"ok_device_depth_minus1",          0, -1, 0, 1, 0},
 {"ok_device_depth_minus2",          0, -2, 0, 1, 0},
 {"ok_device_depth_minus3",          0, -3, 0, 1, 0},
 {"ok_device_depth_minus9",          0, -9, 0, 1, 0},
 {"ok_device_depth3_no_sync",        0, 3, 0, 0, 0},
 {"ok_device_depth3_count",          0, 3, 1, 1, 0},
 {"ok_device_depth0_count",          0, 0, 1, 1, 0},
 {"ok_device_minus2_count",          0, -2, 1, 1, 0},
 {"ok_device_depth3_walk_only",      0, 3, 2, 1, 0},
 {"ok_obj_depth1_response",          1, 1, 0, 1, 0},
 {"ok_table_depth2_response_sync",   2, 2, 0, 1, 0},
 {"ok_table_depth2_response_nosync", 2, 2, 0, 0, 0},
 {"ok_table_depth1_template_skipped", 2, 1, 0, 1, 0},
 {"ok_table_count_depth2",           2, 2, 1, 1, 0},
 {"ok_property_depth0_response",     3, 0, 0, 1, 0},
 {"ok_property_depth5_response",     3, 5, 0, 1, 0},
 {"ok_row_access_get_set",           4, 1, 0, 1, 0},
 {"ok_table_with_get_handler_itself", 5, 1, 0, 1, 0},
 {"ok_long_names_253",               0, 1, 0, 1, 253},
 {"ok_long_names_254",               0, 1, 0, 1, 254},
 {"ok_long_names_255_object_cut",    0, 1, 0, 1, 255},
 {"ok_long_names_256_object_cut",    0, 1, 0, 1, 256},
 {"ok_long_names_300_object_cut",    0, 1, 0, 1, 300},
 {"ok_long_names_1000_object_cut",   0, 1, 0, 1, 1000},
 {"ok_long_names_count",             0, 1, 1, 1, 300},
 /* ---- aborted the original, fixed ---- */
 {"reject_null_element_response",     6, 0, 0, 1, 0},
 {"reject_null_element_response_deep", 6, 3, 0, 1, 0},
 {"reject_null_element_count_depth1", 6, 1, 1, 1, 0},
 {"reject_null_element_minus1",       6, -1, 0, 1, 0},
 {NULL, 0, 0, 0, 0, 0}
};
