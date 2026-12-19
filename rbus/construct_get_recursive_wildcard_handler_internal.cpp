/*
 * TEST CASES / CONSTRUCTOR: construct_get_recursive_wildcard_handler_internal
 *
 * _get_recursive_wildcard_handler_internal(handle, parameterName, comp, properties, pCount, syncParents): copies the name into instanceName[256] (cut to 255 characters),
 * drops a trailing ".*", then: a '*' inside the name -> the part before it must be a table (error when missing / not a table), the table is synchronised and the function
 * recurses once per row (not the "{i}" template) with "<prefix><row><rest>", stopping at the first error; a name ending in '.' is a partial path -> the element found is walked by
 * _get_recursive_partialpath_handler (with the name as query when the element is a registration node containing "{i}"); anything else is a single parameter: its getHandler is
 * called with the name, counted when it succeeds, and its result is returned (an element without getHandler, or a table, returns success).
 * Fixed element tree used by every case (instance paths): Device (Prop ok, NoH no handler, Fail failing handler, Obj{Q}, Tbl table with sync handler and rows 1, 2 and the {i}
 * template, each with the property P). The lookup stand-in records every (name, syncTables).
 * Inputs crossed: single / partial / wildcard / ".*" names, missing elements, a non-table before the '*', failing parameter in the middle of a wildcard, the {i} registration
 * element, names of 254 .. 1000 characters, empty name, "*", NULL pCount, NULL handle.
 * Expected (CORRECT behaviour): the lookups, callbacks, *pCount and result of the reference in the runner; an empty name or "*" is an unknown element, never a read before
 * instanceName[0]; a NULL handle or pCount is refused with INVALID_INPUT before anything is looked up.
 * IMPORTANT array underflow: length = strlen(instanceName) - 1 is -1 for an empty name, and "*" tests instanceName[length - 1] = instanceName[-1]: a stack read before the array
 * (reject_underflow_* rows). Rows named reject_* aborted the original; they pass with fixes 1-2.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, pre, pad, post, kind}; parameterName = pre + pad 'x' + post; kind 0 normal, 1 NULL pCount, 2 NULL handle, 3 NULL parameterName */
wcd_case_t wcd_suite[] = {
 {"ok_single_property",                 "Device.Prop", 0, "", 0},
 {"ok_single_no_handler",               "Device.NoH", 0, "", 0},
 {"ok_single_failing_handler",          "Device.Fail", 0, "", 0},
 {"ok_single_table_returns_success",    "Device.Tbl", 0, "", 0},
 {"ok_single_missing",                  "Device.Missing", 0, "", 0},
 {"ok_single_nested_property",          "Device.Obj.Q", 0, "", 0},
 {"ok_partial_object",                  "Device.Obj.", 0, "", 0},
 {"ok_partial_device_recurses_all",     "Device.", 0, "", 0},
 {"ok_partial_table_rows",              "Device.Tbl.", 0, "", 0},
 {"ok_partial_one_row",                 "Device.Tbl.1.", 0, "", 0},
 {"ok_partial_missing",                 "Device.Nope.", 0, "", 0},
 {"ok_partial_registration_element",    "Device.Tbl.{i}.", 0, "", 0},
 {"ok_dot_star_is_partial",             "Device.Tbl.*", 0, "", 0},
 {"ok_dot_star_missing",                "Device.Nope.*", 0, "", 0},
 {"ok_wildcard_property_of_rows",       "Device.Tbl.*.P", 0, "", 0},
 {"ok_wildcard_rows_then_partial",       "Device.Tbl.*.", 0, "", 0},
 {"ok_wildcard_missing_leaf_stops",     "Device.Tbl.*.Zzz", 0, "", 0},
 {"ok_wildcard_missing_table",          "Device.Nope.*.P", 0, "", 0},
 {"ok_wildcard_prefix_not_a_table",     "Device.*.P", 0, "", 0},
 {"ok_wildcard_on_property_not_table",  "Device.Prop.*.P", 0, "", 0},
 {"ok_dot_only",                        ".", 0, "", 0},
 {"ok_single_char_name",                "D", 0, "", 0},
 {"ok_name_len_254",                    "Device.Prop", 243, "", 0},
 {"ok_name_len_255",                    "Device.Prop", 244, "", 0},
 {"ok_name_len_256_cut",                "Device.Prop", 245, "", 0},
 {"ok_name_len_1000_cut",               "Device.Prop", 989, "", 0},
 {"ok_partial_len_300_cut",             "Device.Prop", 289, ".", 0},
 {"ok_wildcard_len_300_cut",            "Device.Tbl.*.P", 286, "", 0},
 {"ok_wildcard_long_prefix_cut",        "Device.Tbl.", 300, ".*.P", 0},
 /* ---- aborted the original, fixed ---- */
 {"reject_underflow_empty_name",         "", 0, "", 0},
 {"reject_underflow_star_only",          "*", 0, "", 0},
 {"reject_null_pcount_single",           "Device.Prop", 0, "", 1},
 {"reject_null_handle",                  "Device.Prop", 0, "", 2},
 {"reject_null_parameter_name",            "", 0, "", 3},
 {NULL, "", 0, "", 0}
};
