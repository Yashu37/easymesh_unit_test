/*
 * TEST CASES / CONSTRUCTOR: construct_duplicateNode
 *
 * duplicateNode(sourceNode, parentNode, name): creates a copy of sourceNode named `name` as the LAST child of parentNode: fullName "<parent fullName>.<name>", name, type and
 * cbTable copied from the source, parent set; then every child of the source is duplicated below the new node (same names, in order, fullName "<new fullName>.<child>").
 * The source tree is not changed, the existing children of the parent stay in place and come first. Returns the new node.
 * Inputs crossed: source shapes (leaf, chain of 3, two levels, chain of 40, five siblings, mixed), 0 .. 3 existing children of the parent, element types, short / long
 * names so that the fullName is 8 .. 255 characters and 256 .. 263 (cut in fullName[256]), a child fullName that crosses 256, NULL source / parent / name, NULL parent fullName.
 * Expected (CORRECT behaviour): the tree under the parent written by the reference in the runner (names, full names, types, callback tables, parent links, order).
 * spec_* rows are wrong behaviour of the original that does not abort: a fullName of 256 characters or more is cut in fullName[256] (also for a child), and a parent without
 * fullName gives the node the name "(null).<name>". No array overflow / underflow (snprintf is bounded).
 * Rows named reject_* (crash_* on the original: NULL sourceNode dereferenced at sourceNode->type, NULL parentNode at parentNode->fullName, NULL name in strdup) expect NULL and an unchanged tree.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, parent_full, nsib, shape, top_name, gen, type, nulls} */
dn_case_t dn_suite[] = {
 {"ok_leaf",                              "Device.A", 0, 0, "x",   0, 1, 0},
 {"ok_leaf_row_name",                     "Device.Table", 0, 0, "1", 0, 1, 0},
 {"ok_leaf_after_one_sibling",            "Device.A", 1, 0, "x",   0, 1, 0},
 {"ok_leaf_after_three_siblings",         "Device.A", 3, 0, "x",   0, 1, 0},
 {"ok_chain_3",                           "Device.A", 0, 1, "row", 0, 1, 0},
 {"ok_two_levels",                        "Device.A", 0, 2, "row", 0, 1, 0},
 {"ok_chain_40",                          "Device.A", 0, 3, "row", 0, 1, 0},
 {"ok_five_siblings",                     "Device.A", 0, 4, "row", 0, 1, 0},
 {"ok_mixed_tree",                        "Device.A", 0, 5, "row", 0, 1, 0},
 {"ok_mixed_tree_after_siblings",         "Device.A", 2, 5, "row", 0, 1, 0},
 {"ok_type_table",                        "Device.A", 0, 2, "row", 0, 2, 0},
 {"ok_type_method",                       "Device.A", 0, 1, "row", 0, 3, 0},
 {"ok_type_event",                        "Device.A", 0, 0, "row", 0, 4, 0},
 {"ok_one_char_parent",                   "D",        0, 1, "x",   0, 1, 0},
 {"ok_top_full_len_120",                  "Device.A", 0, 2, "",  120, 1, 0},
 {"ok_top_full_len_200",                  "Device.A", 0, 1, "",  200, 1, 0},
 {"ok_top_full_len_254",                  "Device.A", 0, 0, "",  254, 1, 0},
 {"ok_top_full_len_255",                  "Device.A", 0, 0, "",  255, 1, 0},
 {"ok_long_parent_short_name",            "Device.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 0, 1, "x", 0, 1, 0},
 {"ok_child_full_len_255",                 "Device.A", 0, 4, "",  252, 1, 0},
 /* wrong behaviour on the original (stay failing) */
 {"spec_top_full_len_256",                "Device.A", 0, 0, "",  256, 1, 0},
 {"spec_top_full_len_263",                "Device.A", 0, 0, "",  263, 1, 0},
 {"spec_top_full_len_300_with_children",  "Device.A", 0, 2, "",  300, 1, 0},
 {"spec_child_full_len_256",              "Device.A", 0, 4, "",  253, 1, 0},
 {"spec_child_cut_in_chain_40",           "Device.A", 0, 3, "",  240, 1, 0},
 {"spec_parent_without_full_name",        "Device.A", 0, 0, "x",   0, 1, 4},
 /* ---- abort the original (run last, unforked) ---- */
 {"reject_null_source",                   "Device.A", 0, 0, "x",   0, 1, 1},
 {"reject_null_parent",                   "Device.A", 0, 0, "x",   0, 1, 2},
 {"reject_null_name",                     "Device.A", 0, 0, "x",   0, 1, 3},
 {NULL, NULL, 0, 0, NULL, 0, 0, 0}
};
