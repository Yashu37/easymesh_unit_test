/*
 * TEST CASES / CONSTRUCTOR: construct_insertElement
 *
 * insertElement(root, elem): NULL root or elem -> NULL. Otherwise the dotted elem->name is split on '.' (empty tokens skipped); a TABLE name loses a trailing ".{i}." / ".{i}".
 * For each token the existing child is followed or a new child (first child, or the last sibling's next) is created with fullName = parent fullName + "." + token (the first level:
 * the token). The last node gets the type and the handlers of elem (a TABLE keeps elem's method handler as its tableSyncHandler, everything else as methodHandler), a TABLE also gets
 * a "{i}" row template child. replicateAcrossTableRowInstances(node) is called and the node returned.
 * Elements are registered with unique handler values per call (pre1 = 1, pre2 = 2, element under test = 3).
 * Inputs crossed: properties / events / methods / tables ("Device.T.{i}.", "Device.T.{i}", "Device.T"), one to five levels, siblings at several depths, a shared prefix, an object
 * node later registered, the same element registered twice, an element below a table row template, a table below a table row template, single token, leading / double dots,
 * names of 10 .. 300 characters (fullName longer than 255), NULL root / elem / name.
 * Expected (CORRECT behaviour): the whole resulting tree (fullName | name | type | handlers per node, in child / sibling order) of the reference model in the runner, the returned node
 * and the one replicate call. spec_* rows are wrong behaviour of the original, they stay failing: fullName of a node (or of a row template) of 256 characters or more is cut in
 * buff[256]; registering a table replaces the children already below it (a property registered earlier under "{i}", or the previous row template), and a name without any token
 * ("", "..") changes the root node itself (type / handlers) and returns it.
 * No array overflow / underflow: buff[256] is written by snprintf. Rows named crash_* abort the original (a NULL name is passed to strdup): they run LAST and UNFORKED.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define PR RBUS_ELEMENT_TYPE_PROPERTY
#define TB RBUS_ELEMENT_TYPE_TABLE
#define EV RBUS_ELEMENT_TYPE_EVENT
#define ME RBUS_ELEMENT_TYPE_METHOD
/* {name, pre1, pre1type, pre2, pre2type, name, gen, type, nulls, spec} */
rie_case_t rie_suite[] = {
 {"ok_property_two_levels",              NULL, 0, NULL, 0, "Device.Name", 0, PR, 0, 0},
 {"ok_property_five_levels",             NULL, 0, NULL, 0, "Device.A.B.C.D", 0, PR, 0, 0},
 {"ok_single_token",                     NULL, 0, NULL, 0, "A", 0, PR, 0, 0},
 {"ok_event",                            NULL, 0, NULL, 0, "Device.Evt!", 0, EV, 0, 0},
 {"ok_method",                           NULL, 0, NULL, 0, "Device.Reset()", 0, ME, 0, 0},
 {"ok_object_type_zero",                 NULL, 0, NULL, 0, "Device.Obj", 0, 0, 0, 0},
 {"ok_second_sibling",                   "Device.A", PR, NULL, 0, "Device.B", 0, PR, 0, 0},
 {"ok_third_sibling_deep",               "Device.A.X", PR, "Device.A.Y", PR, "Device.A.Z", 0, PR, 0, 0},
 {"ok_shared_prefix",                    "Device.WiFi.Radio", PR, NULL, 0, "Device.WiFi.SSID", 0, PR, 0, 0},
 {"ok_different_branch_same_leaf",       "Device.A.Name", PR, "Device.B.Name", PR, "Device.C.Name", 0, PR, 0, 0},
 {"ok_object_registered_later",          "Device.A.B", PR, NULL, 0, "Device.A", 0, EV, 0, 0},
 {"ok_same_element_twice_updated",       "Device.A", PR, NULL, 0, "Device.A", 0, ME, 0, 0},
 {"ok_leading_dot",                      NULL, 0, NULL, 0, ".Device.A", 0, PR, 0, 0},
 {"ok_double_dot",                       NULL, 0, NULL, 0, "Device..A", 0, PR, 0, 0},
 {"ok_trailing_dot",                     NULL, 0, NULL, 0, "Device.A.", 0, PR, 0, 0},
 {"ok_table_dotted_i",                   NULL, 0, NULL, 0, "Device.T.{i}.", 0, TB, 0, 0},
 {"ok_table_i_no_trailing_dot",          NULL, 0, NULL, 0, "Device.T.{i}", 0, TB, 0, 0},
 {"ok_table_plain_name",                 NULL, 0, NULL, 0, "Device.T", 0, TB, 0, 0},
 {"ok_table_short_name",                 NULL, 0, NULL, 0, "T", 0, TB, 0, 0},
 {"ok_table_name_exactly_i",             NULL, 0, NULL, 0, "{i}.", 0, TB, 0, 0},
 {"ok_property_under_row_template",      "Device.T.{i}.", TB, NULL, 0, "Device.T.{i}.Name", 0, PR, 0, 0},
 {"ok_two_properties_under_template",    "Device.T.{i}.", TB, "Device.T.{i}.A", PR, "Device.T.{i}.B", 0, PR, 0, 0},
 {"ok_table_under_row_template",         "Device.T.{i}.", TB, NULL, 0, "Device.T.{i}.U.{i}.", 0, TB, 0, 0},
 {"ok_table_next_to_property",           "Device.A", PR, NULL, 0, "Device.T.{i}.", 0, TB, 0, 0},
 {"ok_two_tables",                       "Device.T.{i}.", TB, NULL, 0, "Device.U.{i}.", 0, TB, 0, 0},
 {"ok_name_len_250",                     NULL, 0, NULL, 0, NULL, 250, PR, 0, 0},
 {"ok_name_len_255",                     NULL, 0, NULL, 0, NULL, 255, PR, 0, 0},
 {"ok_table_len_251_template_255",       NULL, 0, NULL, 0, NULL, 251, TB, 0, 0},
 {"ok_null_root",                        NULL, 0, NULL, 0, "Device.A", 0, PR, 1, 0},
 {"ok_null_elem",                        NULL, 0, NULL, 0, "Device.A", 0, PR, 2, 0},
 /* wrong behaviour on the original (stay failing) */
 {"spec_name_len_256_fullname_cut",      NULL, 0, "Device.A", PR, NULL, 256, PR, 0, 0},
 {"spec_name_len_300_fullname_cut",      "Device.A", PR, NULL, 0, NULL, 300, PR, 0, 0},
 {"spec_table_len_252_template_cut",     NULL, 0, NULL, 0, NULL, 252, TB, 0, 0},
 {"spec_table_after_child_loses_children", "Device.T.{i}.P", PR, NULL, 0, "Device.T.{i}.", 0, TB, 0, 0},
 {"spec_table_reregistered_replaces_template", "Device.T.{i}.", TB, "Device.T.{i}.P", PR, "Device.T.{i}.", 0, TB, 0, 0},
 {"spec_empty_name_changes_root",        NULL, 0, NULL, 0, "", 0, PR, 0, 1},
 {"spec_table_empty_name_changes_root",  "Device.A", PR, NULL, 0, "", 0, TB, 0, 1},
 {"spec_dots_only_changes_root",         "Device.A", PR, NULL, 0, "..", 0, PR, 0, 1},
 /* ---- abort the original (run last, unforked) ---- */
 {"crash_null_name",                     NULL, 0, NULL, 0, NULL, 0, PR, 3, 0},
 {NULL, NULL, 0, NULL, 0, NULL, 0, 0, 0, 0}
};
