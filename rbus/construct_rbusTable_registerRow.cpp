/*
 * TEST CASES / CONSTRUCTOR: construct_rbusTable_registerRow
 *
 * rbusTable_registerRow(handle, tableName, instNum, aliasName): NULL handle / tableName is INVALID_INPUT, a handle that is not a regular handle is INVALID_HANDLE. The row name is
 * tableName followed by the instance number (an unsigned number); a name of 256 characters or more is INVALID_INPUT; an existing row or a missing table is INVALID_INPUT;
 * otherwise the row is registered (registerTableRow with table name, alias, instNum) and the result is SUCCESS.
 * Table "Device.Tbl." exists, plus tables of exact name lengths for the 255 / 256 character boundary. Inputs crossed: instance numbers 0, 1, 2147483647, 2147483648, 4294967295,
 * rows that already exist, missing table, alias NULL / "ali" / empty / 300 characters, table names of 11 .. 300 characters, regular / direct handle, NULL handle / tableName,
 * registering the same row twice.
 * Expected (CORRECT behaviour): the return codes and the registerTableRow calls of the reference in the runner. spec_* rows are wrong behaviour of the original, they stay failing:
 * the instance number is formatted with %d, so numbers from 2147483648 up get a '-' in the row name (the existing-row check then never finds the row: a second registration of
 * the same row succeeds, and a table name 245 characters long with instNum 2147483648 is refused although the unsigned name has 255 characters).
 * No array overflow / underflow: rowName[256] is written by snprintf and rc is checked. No row aborts the original.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, tlen, table, pre, inst, alias, htype, nulls, twice} */
rtreg_case_t rtreg_suite[] = {
 {"ok_register_row",                  0, 1, -1, 1, 1, 0, 0, 0},
 {"ok_register_row_inst_0",           0, 1, -1, 0, 1, 0, 0, 0},
 {"ok_register_row_big_inst",         0, 1, -1, 2147483647u, 1, 0, 0, 0},
 {"ok_register_alias_null",           0, 1, -1, 5, 0, 0, 0, 0},
 {"ok_register_alias_empty",          0, 1, -1, 5, 2, 0, 0, 0},
 {"ok_register_alias_300",            0, 1, -1, 5, 3, 0, 0, 0},
 {"ok_row_exists",                    0, 1, 3, 3, 1, 0, 0, 0},
 {"ok_other_row_exists",              0, 1, 3, 4, 1, 0, 0, 0},
 {"ok_table_missing",                 0, 0, -1, 1, 1, 0, 0, 0},
 {"ok_register_twice_small",          0, 1, -1, 7, 1, 0, 0, 1},
 {"ok_direct_handle",                 0, 1, -1, 1, 1, 1, 0, 0},
 {"ok_null_handle",                   0, 1, -1, 1, 1, 0, 1, 0},
 {"ok_null_table_name",               0, 1, -1, 1, 1, 0, 2, 0},
 {"ok_table_len_250_inst_12345_fits_255", 250, 1, -1, 12345, 1, 0, 0, 0},
 {"ok_table_len_250_inst_123456_is_256", 250, 1, -1, 123456, 1, 0, 0, 0},
 {"ok_table_len_254_inst_1",          254, 1, -1, 1, 1, 0, 0, 0},
 {"ok_table_len_254_inst_12_is_256",  254, 1, -1, 12, 1, 0, 0, 0},
 {"ok_table_len_255_inst_1_is_256",   255, 1, -1, 1, 1, 0, 0, 0},
 {"ok_table_len_300",                 300, 1, -1, 1, 1, 0, 0, 0},
 {"ok_table_len_300_missing",         300, 0, -1, 1, 1, 0, 0, 0},
 {"ok_table_len_245_inst_4294967295_is_255_unsigned", 245, 1, -1, 4294967295u, 1, 0, 0, 0},
 /* wrong behaviour on the original (stay failing): instNum formatted with %d */
 {"spec_register_twice_inst_2147483648",  0, 1, -1, 2147483648u, 1, 0, 0, 1},
 {"spec_register_twice_inst_4294967295",  0, 1, -1, 4294967295u, 1, 0, 0, 1},
 {"spec_table_len_245_inst_2147483648",   245, 1, -1, 2147483648u, 1, 0, 0, 0},
 {"spec_row_exists_inst_3000000000",      0, 1, 3000000000u, 3000000000u, 1, 0, 0, 0},
 {NULL, 0, 0, 0, 0, 0, 0, 0, 0}
};
