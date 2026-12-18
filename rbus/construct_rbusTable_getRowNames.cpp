/*
 * TEST CASES / CONSTRUCTOR: construct_rbusTable_getRowNames
 *
 * rbusTable_getRowNames(handle, tableName, &rowNames): NULL handle is INVALID_INPUT, a non-regular handle INVALID_HANDLE. *rowNames is cleared, the request (tableName, -1, 1) is sent
 * to the table's provider over the private connection when there is one, else over the handle's connection, and the response (provider code, count, then count x (instNum, alias))
 * becomes a linked list of { name = "<tableName><instNum>.", instNum, alias (NULL when empty), next }. A failing bus call is mapped to an rbus error; a provider code other than
 * success (rbus 0 or legacy 100) is returned (legacy codes above 100 are mapped), *rowNames stays NULL; count <= 0 gives SUCCESS and NULL.
 * Inputs crossed: 0 .. 3 rows, count 0 / negative, count larger than the rows in the response, aliases empty / set / mixed / 300 characters, instance numbers 0, INT_MAX, negative,
 * provider codes (0, 100, 3, 50, 102, 192, 9008, 9999), bus errors (general, invalid param, state, timeout, entry not found), private connection, no connection, table names of
 * 11 .. 256 characters, direct handle, NULL handle / tableName / rowNames.
 * Expected (CORRECT behaviour): the return code, the request and the row list of the reference in the runner; a NULL tableName / rowNames is refused with INVALID_INPUT.
 * spec_* rows are wrong behaviour of the original, they stay failing: row names that do not fit fullName[256] are cut (table name + instance number + '.' of 256 characters or more);
 * a count larger than the number of rows in the response is accepted and the missing rows are built from uninitialised instance numbers.
 * No array overflow / underflow: fullName[256] is written by snprintf. Rows named crash_* abort the original (NULL arguments): they run LAST and UNFORKED.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, tlen, core_rc, ret, count, rows, alias, inst, priv, htype, nulls} */
rgrn_case_t rgrn_suite[] = {
 {"ok_three_rows_aliases",            0, 0, 0, 3, 3, 1, 0, 0, 0, 0},
 {"ok_three_rows_no_alias",           0, 0, 0, 3, 3, 0, 0, 0, 0, 0},
 {"ok_rows_mixed_alias",              0, 0, 0, 3, 3, 2, 0, 0, 0, 0},
 {"ok_one_row",                       0, 0, 0, 1, 1, 1, 0, 0, 0, 0},
 {"ok_zero_rows",                     0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
 {"ok_negative_count",                0, 0, 0, -3, 0, 0, 0, 0, 0, 0},
 {"ok_legacy_success_100",            0, 0, 100, 2, 2, 1, 0, 0, 0, 0},
 {"ok_provider_error_3",              0, 0, 3, 2, 2, 1, 0, 0, 0, 0},
 {"ok_provider_error_50",             0, 0, 50, 2, 2, 1, 0, 0, 0, 0},
 {"ok_provider_error_legacy_102",     0, 0, 102, 2, 2, 1, 0, 0, 0, 0},
 {"ok_provider_error_legacy_192",     0, 0, 192, 2, 2, 1, 0, 0, 0, 0},
 {"ok_provider_error_legacy_9008",    0, 0, 9008, 2, 2, 1, 0, 0, 0, 0},
 {"ok_provider_error_legacy_9999",    0, 0, 9999, 2, 2, 1, 0, 0, 0, 0},
 {"ok_bus_error_general",             0, 1, 0, 0, 0, 0, 0, 0, 0, 0},
 {"ok_bus_error_invalid_param",       0, 2, 0, 0, 0, 0, 0, 0, 0, 0},
 {"ok_bus_error_timeout",             0, 7, 0, 0, 0, 0, 0, 0, 0, 0},
 {"ok_bus_error_entry_not_found",     0, 17, 0, 0, 0, 0, 0, 0, 0, 0},
 {"ok_bus_error_unknown_99",          0, 99, 0, 0, 0, 0, 0, 0, 0, 0},
 {"ok_private_connection",            0, 0, 0, 2, 2, 1, 0, 1, 0, 0},
 {"ok_no_connection",                 0, 0, 0, 2, 2, 1, 0, 0, 0, 4},
 {"ok_inst_zero",                     0, 0, 0, 2, 2, 1, 1, 0, 0, 0},
 {"ok_inst_int_max",                  0, 0, 0, 2, 2, 1, 2, 0, 0, 0},
 {"ok_inst_negative",                 0, 0, 0, 2, 2, 1, 3, 0, 0, 0},
 {"ok_alias_300",                     0, 0, 0, 2, 2, 3, 0, 0, 0, 0},
 {"ok_table_len_240_rows",            240, 0, 0, 2, 2, 1, 0, 0, 0, 0},
 {"ok_table_len_253_name_255_fits",   253, 0, 0, 1, 1, 1, 0, 0, 0, 0},
 {"ok_table_len_256_refused_by_bus",  256, 0, 0, 1, 1, 1, 0, 0, 0, 0},
 {"ok_direct_handle",                 0, 0, 0, 1, 1, 1, 0, 0, 1, 0},
 {"ok_null_handle",                   0, 0, 0, 1, 1, 1, 0, 0, 0, 1},
 /* wrong behaviour on the original (stay failing) */
 {"spec_table_len_254_name_cut",      254, 0, 0, 1, 1, 1, 0, 0, 0, 0},
 {"spec_table_len_255_name_cut",      255, 0, 0, 2, 2, 1, 0, 0, 0, 0},
 {"spec_count_larger_than_rows",      0, 0, 0, 5, 2, 1, 0, 0, 0, 0},
 /* ---- abort the original (run last, unforked) ---- */
 {"crash_null_row_names",             0, 0, 0, 1, 1, 1, 0, 0, 0, 3},
 {"crash_null_table_name",            0, 0, 0, 1, 1, 1, 0, 0, 0, 2},
 {NULL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
};
