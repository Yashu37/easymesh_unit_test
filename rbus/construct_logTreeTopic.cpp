/*
 * TEST CASES / CONSTRUCTOR: construct_logTreeTopic (fixed copy: the crash_ rows are renamed reject_)
 *
 * logTreeTopic(topic, depth) (rtRoutingTree.c, used by rtRoutingTree_LogTopicTree): logs one line per topic, "<fullName or root> <n routes>,<n routes2> [<route ptrs>] (<route2 ptrs>)", built with
 * appendLogMessage into the local char logLine[1024] (every append is cut so that the line never exceeds 1022 characters), then recurses into childList.
 * Rows: {name, kind, n1, n2, namelen, kids, lists}: kind 1 root topic (parent NULL, label "root" whatever its fullName) with n1 routes in routeList and n2 in routeList2; kind 2 topic with a parent and a
 * fullName of namelen characters; kind 3 a root with `kids` children (one route each); kind 4 a chain `kids` levels deep; kind 10 a topic with a parent whose fullName is NULL; kind 6 NULL topic;
 * kind 7 / 8 a NULL rtTreeRoute entry in routeList / routeList2; kind 9 a NULL entry in childList. lists = 1 creates the (empty) lists even when n is 0.
 * The runner builds the structures from an independent description (exact-size heap objects with a poisoned guard behind each), computes every expected line itself (pre-order, truncated at 1022
 * characters) and compares it with what the function logged (stand-in rtLogPrintf records it).
 * Expected (CORRECT behaviour): the lines match the model, no line longer than 1022 characters, nothing written outside logLine; a NULL topic, a NULL route entry and a NULL child are skipped or printed
 * as a NULL pointer instead of being dereferenced.
 * IMPORTANT: none - appendLogMessage always leaves one spare byte (len - strlen - 1), so logLine[1024] cannot overflow (the boundary rows prove it).
 * crash_* rows abort the original (run last, unforked): a NULL topic / NULL route entry / NULL child entry is dereferenced.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, kind, n1, n2, namelen, kids, lists} */
lt_case_t lt_suite[] = {
 {"ok_root_without_lists",                     1,   0,   0,    0, 0, 0},
 {"ok_root_with_empty_lists",                  1,   0,   0,    0, 0, 1},
 {"ok_root_label_ignores_full_name",           1,   2,   3,    0, 0, 1},
 {"ok_only_first_list_filled",                 1,   3,   0,    0, 0, 1},
 {"ok_only_second_list_filled",                1,   0,   3,    0, 0, 1},
 {"ok_routes_separated_by_commas",             1,   5,   4,    0, 0, 1},
 {"ok_one_route_each",                         1,   1,   1,    0, 0, 1},
 {"ok_child_topic_uses_full_name",             2,   1,   1,   20, 0, 1},
 {"ok_child_topic_empty_name",                 2,   0,   0,    0, 0, 1},
 {"ok_name_length_1010",                       2,   0,   0, 1010, 0, 0},
 {"ok_name_length_1011",                       2,   0,   0, 1011, 0, 0},
 {"ok_name_length_1012_line_exactly_1022",     2,   0,   0, 1012, 0, 0},
 {"ok_name_length_1013_line_cut_to_1022",      2,   0,   0, 1013, 0, 0},
 {"ok_name_length_1014",                       2,   0,   0, 1014, 0, 0},
 {"ok_name_length_1015",                       2,   0,   0, 1015, 0, 0},
 {"ok_name_length_1023",                       2,   0,   0, 1023, 0, 0},
 {"ok_name_length_1024",                       2,   0,   0, 1024, 0, 0},
 {"ok_name_length_2000",                       2,   0,   0, 2000, 0, 0},
 {"ok_name_length_20000",                      2,   0,   0,20000, 0, 0},
 {"ok_name_1005_and_routes_cut",               2,   4,   4, 1005, 0, 1},
 {"ok_many_routes_first_list_cut",             1, 200,   0,    0, 0, 1},
 {"ok_many_routes_second_list_cut",            1,  10, 300,    0, 0, 1},
 {"ok_many_routes_both_lists_cut",             1, 500, 500,    0, 0, 1},
 {"ok_long_name_and_many_routes",              2, 100, 100, 3000, 0, 1},
 {"ok_flat_children_in_order",                 3,   0,   0,    0, 5, 1},
 {"ok_root_with_one_child",                    3,   0,   0,    0, 1, 1},
 {"ok_chain_depth_10",                         4,   0,   0,    0,10, 1},
 {"ok_chain_depth_32",                         4,   0,   0,    0,32, 1},
 {"ok_chain_depth_100",                        4,   0,   0,    0,100,1},
 {"ok_child_without_full_name_prints_null",   10,   0,   0,    0, 0, 1},
 /* the original dereferences the NULL here (crash_null_topic, crash_null_route_entry_in_first_list, crash_null_route_entry_in_second_list, crash_null_child_entry); the fixed copy skips / prints (nil) */
 {"reject_null_topic",                          6,   0,   0,    0, 0, 0},
 {"reject_null_route_entry_in_first_list",      7,   3,   0,    0, 0, 1},
 {"reject_null_route_entry_in_second_list",     8,   0,   3,    0, 0, 1},
 {"reject_null_child_entry",                    9,   0,   0,    0, 2, 1},
 {NULL, 0, 0, 0, 0, 0, 0}
};
