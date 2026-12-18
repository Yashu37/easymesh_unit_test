/*
 * TEST CASES / CONSTRUCTOR: construct_get_recursive_partialpath_handler
 *
 * _get_recursive_partialpath_handler(node, query, handle, comp, properties, pCount, level): for a table node WITH a getHandler it calls it once with the partial path (the
 * registered name, converted with the query when a query is given, plus ".", cut to 254 characters) and stops; a table with only a tableSyncHandler is synchronised first;
 * then every child: a non-table child with a getHandler is called with its (converted) name and counted when it succeeds; any other child with children is recursed into,
 * except a row template "{i}" below a table without table getHandler; the rest is skipped. The converted name comes from _convert_reg_name_to_instance_name, which
 * replaces "{i}" by the instance text of the query and then appends the rest of the registered name.
 * Node layout used by every case: "Device.T.{i}.Tbl" (+ npad characters) for a table, "Device.T.{i}" for an object; children "Device.T.{i}.Prop" (+ pad), object child
 * "Device.T.{i}.Obj" with the property "Device.T.{i}.Obj.Prop", row template child "Device.T.{i}.Tbl.{i}" with a property below it. The query is "Device.T." + qpad
 * characters + "." (qpad -1: no query). Converted names are at most 255 characters (instanceName[256] with its NUL): longer ones are the CORRECT-behaviour truncation.
 * Inputs crossed: node object / table with getHandler (0 / 1 / 2 properties, failing) / table with sync / plain table / NULL node, 0-3 children of every kind, with and without
 * query, registered and converted names of 252 .. 400 characters, NULL pCount.
 * Expected (CORRECT behaviour): the callbacks in tree order with the converted names (cut to 255 characters; table partial path cut to 254), *pCount = number of properties
 * returned, properties list = the same number; a NULL pCount -> nothing is called.
 * IMPORTANT array overflow: the helper writes the converted name into instanceName[256] with no bound, so a registered name or a query instance text that makes the
 * converted name 256 characters or longer overflows the stack array (reject_overflow_* rows). Rows named reject_* (the crash_ rows of the original) pass with fixes 1-2.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define NC {0, 0}, {0, 0}, {0, 0}
/* {name, ntype, npad, qpad, tbl_props, tbl_rc, {c0, c1, c2}, kind} */
gpp_case_t gpp_suite[] = {
 {"ok_null_node",                         3, 0, -1, 0, 0, {NC}, 0},
 {"ok_object_no_children",                0, 0, -1, 0, 0, {NC}, 0},
 {"ok_object_property",                   0, 0, -1, 0, 0, {{1, 0}, {0, 0}, {0, 0}}, 0},
 {"ok_object_property_query",             0, 0, 7, 0, 0, {{1, 0}, {0, 0}, {0, 0}}, 0},
 {"ok_two_properties_query",              0, 0, 3, 0, 0, {{1, 0}, {1, 0}, {0, 0}}, 0},
 {"ok_failing_property_not_counted",      0, 0, 3, 0, 0, {{2, 0}, {1, 0}, {0, 0}}, 0},
 {"ok_property_without_handler_skipped",  0, 0, 3, 0, 0, {{3, 0}, {1, 0}, {0, 0}}, 0},
 {"ok_nested_object_recursed",            0, 0, 3, 0, 0, {{4, 0}, {1, 0}, {0, 0}}, 0},
 {"ok_nested_object_no_query",            0, 0, -1, 0, 0, {{4, 0}, {0, 0}, {0, 0}}, 0},
 {"ok_table_get_handler_0_extra",         1, 0, 5, 0, 0, {{1, 0}, {0, 0}, {0, 0}}, 0},
 {"ok_table_get_handler_1_extra",         1, 0, 5, 1, 0, {{1, 0}, {0, 0}, {0, 0}}, 0},
 {"ok_table_get_handler_2_extra_no_query", 1, 0, -1, 2, 0, {NC}, 0},
 {"ok_table_get_handler_fails",           1, 0, 5, 2, 9, {{1, 0}, {0, 0}, {0, 0}}, 0},
 {"ok_table_sync_then_children",          2, 0, 5, 0, 0, {{1, 0}, {4, 0}, {0, 0}}, 0},
 {"ok_plain_table_children",              4, 0, 5, 0, 0, {{1, 0}, {0, 0}, {0, 0}}, 0},
 {"ok_row_template_skipped_under_table",  2, 0, 5, 0, 0, {{5, 0}, {1, 0}, {0, 0}}, 0},
 {"ok_object_row_template_recursed",      0, 0, 5, 0, 0, {{5, 0}, {0, 0}, {0, 0}}, 0},
 {"ok_prop_name_len_254",                 0, 0, 240, 0, 0, {{1, 0}, {0, 0}, {0, 0}}, 0},
 {"ok_prop_name_len_255",                 0, 0, 241, 0, 0, {{1, 0}, {0, 0}, {0, 0}}, 0},
 {"ok_prop_registered_len_240_no_query",  0, 0, -1, 0, 0, {{1, 223}, {0, 0}, {0, 0}}, 0},
 {"ok_table_name_len_253",                1, 0, 240, 0, 0, {NC}, 0},
 {"ok_table_name_len_254_partial_cut",    1, 0, 241, 0, 0, {NC}, 0},
 {"ok_table_name_len_255_partial_cut",    1, 0, 242, 0, 0, {NC}, 0},
 {"ok_null_pcount_nothing_succeeds",      0, 0, 3, 0, 0, {{3, 0}, {0, 0}, {0, 0}}, 1},
 /* ---- aborted the original, fixed ---- */
 {"reject_overflow_prop_query_256",        0, 0, 242, 0, 0, {{1, 0}, {0, 0}, {0, 0}}, 0},
 {"reject_overflow_prop_query_300",        0, 0, 300, 0, 0, {{1, 0}, {0, 0}, {0, 0}}, 0},
 {"reject_overflow_prop_query_1000",       0, 0, 1000, 0, 0, {{1, 0}, {0, 0}, {0, 0}}, 0},
 {"reject_overflow_prop_second_child",     0, 0, 242, 0, 0, {{3, 0}, {1, 0}, {0, 0}}, 0},
 {"reject_overflow_prop_registered_300",   0, 0, 3, 0, 0, {{1, 300}, {0, 0}, {0, 0}}, 0},
 {"reject_overflow_nested_property",       0, 0, 250, 0, 0, {{4, 0}, {0, 0}, {0, 0}}, 0},
 {"reject_overflow_table_registered_300",  1, 300, 3, 0, 0, {NC}, 0},
 {"reject_overflow_table_query_256",       1, 0, 243, 1, 0, {NC}, 0},
 {"reject_overflow_table_query_1000",      1, 0, 1000, 0, 0, {NC}, 0},
 {"reject_null_pcount_property",           0, 0, 3, 0, 0, {{1, 0}, {0, 0}, {0, 0}}, 1},
 {"reject_null_pcount_table",              1, 0, 3, 2, 0, {NC}, 1},
 {NULL, 0, 0, 0, 0, 0, {NC}, 0}
};
