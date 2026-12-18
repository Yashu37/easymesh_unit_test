/*
 * TEST CASES / CONSTRUCTOR: construct_unregisterTableRow
 *
 * unregisterTableRow(handle, rowInstElem): duplicates the row name, tells the value-change code and the provider subscriptions (under handle->handle_subsMutex) that the
 * row goes away, deletes (frees) the row, then publishes RBUS_EVENT_OBJECT_DELETED with name "<table fullName>." (built with snprintf into tableName[256], so a long
 * table name is cut to 255 characters) and data rowName = the row's full name. A publish failure is only a warning.
 * Inputs crossed: table name length 1 / 10 / 253 / 254 / 255 / 256 / 300 / 1000 (the "." is appended), row name length 1 / 10 / 255 / 300 / 1000, subscriptions
 * present / NULL, publish result success / NOSUBSCRIBERS / error, NULL rowInstElem, NULL handle, row without fullName, row without parent.
 * Expected (CORRECT behaviour): the calls in order (value change false, subscriptions removed [only when present], delete, publish) with the cut table name and the full row
 * name; a NULL handle / rowInstElem / row fullName / row parent -> nothing is done at all (no call, the row stays).
 * No array overflow / underflow: snprintf is bounded. Rows named reject_* aborted the original (NULL rowInstElem, NULL handle, row without fullName, row without parent); they
 * pass with fixes 1-2.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, tlen, rlen, subs, pub_rc, kind} */
utr_case_t unregisterTableRow_suite[] = {
 {"ok_basic",                         10, 12, 1, 0, 0},
 {"ok_no_subscriptions",              10, 12, 0, 0, 0},
 {"ok_publish_nosubscribers",         10, 12, 1, 5, 0},
 {"ok_publish_fails",                 10, 12, 1, 9, 0},
 {"ok_table_len_1",                   1, 3, 1, 0, 0},
 {"ok_table_len_253_name_fits",       253, 255, 1, 0, 0},
 {"ok_table_len_254_name_255",        254, 256, 1, 0, 0},
 {"ok_table_len_255_dot_cut",         255, 257, 1, 0, 0},
 {"ok_table_len_256_cut",             256, 258, 1, 0, 0},
 {"ok_table_len_300_cut",             300, 302, 1, 0, 0},
 {"ok_table_len_1000_cut",            1000, 1002, 1, 0, 0},
 {"ok_row_len_1",                     10, 1, 1, 0, 0},
 {"ok_row_len_300_full_in_event",     10, 300, 1, 0, 0},
 {"ok_row_len_1000_full_in_event",    10, 1000, 1, 0, 0},
 {"ok_long_table_long_row_no_subs",   1000, 1000, 0, 0, 0},
 /* ---- aborted the original, fixed ---- */
 {"reject_null_row",                   10, 12, 1, 0, 1},
 {"reject_null_row_no_subs",           10, 12, 0, 0, 1},
 {"reject_null_handle",                10, 12, 1, 0, 2},
 {"reject_null_handle_long_names",     300, 300, 1, 0, 2},
 {"reject_row_fullname_null",          10, 12, 1, 0, 3},
 {"reject_row_parent_null",            10, 12, 1, 0, 4},
 {"reject_row_parent_null_no_subs",    10, 12, 0, 0, 4},
 {NULL, 0, 0, 0, 0, 0}
};
