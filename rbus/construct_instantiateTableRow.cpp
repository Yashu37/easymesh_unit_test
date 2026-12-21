/*
 * TEST CASES / CONSTRUCTOR: construct_instantiateTableRow
 *
 * instantiateTableRow(tableNode, instNum, alias): NULL tableNode returns NULL. Otherwise the child of the table named "{i}" (the row template) is searched (strcmp on every child name
 * up to it) and copied below the table with duplicateNode under the name "<instNum>" (fullName "<table fullName>.<instNum>", the template's children copied below it, the new row appended
 * as the LAST child of the table); a non-NULL alias is stored (strdup) in the row; the row is returned. A table without a row template returns NULL after assert(false) (an abort in
 * a build with assertions) and an error log.
 * Inputs crossed: template shapes (leaf, chain of 3, two levels, five siblings), 0 .. 3 children before the template, 0 .. 3 rows after it, instance numbers 0, 1, 7, 1000000 and 4294967295,
 * alias NULL / "" / "alias" / 100 characters, table fullName of 8 .. 240 characters and long enough that "<full>.<inst>" is 255, 256 .. 263, NULL table, no template, a child without name.
 * Expected (CORRECT behaviour): the table's child list (earlier children and rows unchanged, the new row last) and the new row tree (names, full names, types, callback tables, parent links,
 * alias) written by the reference in the runner; the template tree is unchanged; no template -> NULL; a child without name is skipped (NULL / row as if it were not a match).
 * spec_* rows are wrong behaviour of the original that does not abort: a row fullName of 256 characters or more is cut in duplicateNode's fullName[256] (also for a row child).
 * No array overflow / underflow (name[32] holds at most 10 characters, snprintf is bounded).
 * Rows named reject_* (crash_* on the original: no row template: assert(false); a child without name: strcmp(NULL) in the template search) expect NULL for no template and a row for a nameless child.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, table_full, gen, npre, has_tpl, shape, nrows, inst, alias_kind, nulls} */
itr_case_t itr_suite[] = {
 {"ok_leaf_template",                   "Device.T", 0, 0, 1, 0, 0, 1, 0, 0},
 {"ok_chain_template",                  "Device.T", 0, 0, 1, 1, 0, 1, 0, 0},
 {"ok_two_level_template",              "Device.T", 0, 0, 1, 2, 0, 2, 0, 0},
 {"ok_five_sibling_template",           "Device.T", 0, 0, 1, 3, 0, 3, 0, 0},
 {"ok_one_child_before_template",       "Device.T", 0, 1, 1, 1, 0, 1, 0, 0},
 {"ok_three_children_before_template",  "Device.T", 0, 3, 1, 2, 0, 1, 0, 0},
 {"ok_one_row_after_template",          "Device.T", 0, 0, 1, 1, 1, 2, 0, 0},
 {"ok_three_rows_after_template",       "Device.T", 0, 0, 1, 2, 3, 4, 0, 0},
 {"ok_children_and_rows",               "Device.T", 0, 2, 1, 1, 2, 3, 0, 0},
 {"ok_inst_0",                          "Device.T", 0, 0, 1, 1, 0, 0, 0, 0},
 {"ok_inst_7",                          "Device.T", 0, 0, 1, 0, 0, 7, 0, 0},
 {"ok_inst_1000000",                    "Device.T", 0, 0, 1, 1, 0, 1000000, 0, 0},
 {"ok_inst_max_uint",                   "Device.T", 0, 0, 1, 1, 0, 4294967295u, 0, 0},
 {"ok_alias",                           "Device.T", 0, 0, 1, 1, 0, 5, 2, 0},
 {"ok_alias_empty",                     "Device.T", 0, 0, 1, 1, 0, 5, 1, 0},
 {"ok_alias_100",                       "Device.T", 0, 0, 1, 2, 0, 5, 3, 0},
 {"ok_alias_with_rows",                 "Device.T", 0, 1, 1, 1, 2, 6, 2, 0},
 {"ok_table_full_len_100",              "Device.T", 100, 0, 1, 2, 0, 1, 0, 0},
 {"ok_table_full_len_240",              "Device.T", 240, 0, 1, 1, 0, 12, 0, 0},
 {"ok_row_full_len_255",                "Device.T", 253, 0, 1, 0, 0, 1, 0, 0},
 {"ok_row_full_len_255_inst_2_digits",  "Device.T", 252, 0, 1, 0, 0, 12, 0, 0},
 {"ok_row_child_full_len_255",          "Device.T", 250, 0, 1, 3, 0, 1, 0, 0},
 {"ok_null_table",                      "Device.T", 0, 0, 1, 1, 0, 1, 0, 1},
 /* wrong behaviour on the original (stay failing) */
 {"spec_row_full_len_256",              "Device.T", 254, 0, 1, 0, 0, 1, 0, 0},
 {"spec_row_full_len_263",              "Device.T", 261, 0, 1, 0, 0, 1, 0, 0},
 {"spec_row_full_len_300_with_children","Device.T", 298, 0, 1, 2, 0, 1, 0, 0},
 {"spec_row_child_full_len_256",        "Device.T", 251, 0, 1, 3, 0, 1, 0, 0},
 /* ---- abort the original (run last, unforked) ---- */
 {"reject_no_row_template",             "Device.T", 0, 0, 0, 1, 0, 1, 0, 0},
 {"reject_no_row_template_with_children","Device.T", 0, 2, 0, 1, 2, 1, 2, 0},
 {"reject_child_without_name",          "Device.T", 0, 1, 1, 1, 0, 1, 0, 2},
 {NULL, NULL, 0, 0, 0, 0, 0, 0, 0, 0}
};
