/*
 * TEST CASES / CONSTRUCTOR: construct_rbusValue_ToDebugString
 *
 * rbusValue_ToDebugString(v, buf, buflen): NULL v returns NULL. Otherwise "rbusValue type:<RBUS_TYPE> value:<rbusValue_ToString>" is written to buf (at most buflen bytes, NUL terminated),
 * or, when buf is NULL, to a malloc'ed string of exactly the needed size that the caller frees. A value that has no string form (type NONE, string set to NULL) prints "(null)".
 * Inputs crossed: 17 value kinds (strings of 0, 5, 26 and 5000 characters, "%" conversions inside the value, int / uint / bool / char / bytes / none / invalid type 99) x 9 buffer
 * modes (NULL, exact fit, one byte short, buflen 0, buflen 1, larger buffer, buflen 2^32, 2^32 + 5, 2^31).
 * Expected (CORRECT behaviour): the independent string built in the runner, truncated to buflen - 1 bytes plus NUL, no byte written at or after buflen (a ROD_GUARD poisoned guard behind
 * the exact-size buffer), buf untouched when buflen is 0, the returned pointer == buf when buf is given.
 * spec_* rows are wrong behaviour of the original that does not abort: `int len = buflen` truncates a size_t, so buflen 2^32 gives len 0 (nothing written, the buffer is not NUL
 * terminated) and buflen 2^32 + 5 gives len 5 (the output is cut at 4 characters although the caller has a larger buffer); buflen 2^31 gives a negative len, snprintf then writes the text but no NUL terminator.
 * No array overflow / underflow in fmt[27] (it is only the snprintf format; the size is the exact length of the format + NUL).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, kind, buf} */
dbg_case_t dbg_suite[] = {
 {"ok_null_value_null_buf",            17, 0},
 {"ok_null_value_with_buf",            17, 5},
 {"ok_string_null_buf",                 0, 0},
 {"ok_string_exact_fit",                0, 1},
 {"ok_string_one_short",                0, 2},
 {"ok_string_buflen_0",                 0, 3},
 {"ok_string_buflen_1",                 0, 4},
 {"ok_string_large_buffer",             0, 5},
 {"ok_int32_null_buf",                  1, 0},
 {"ok_int32_exact_fit",                 1, 1},
 {"ok_int32_one_short",                 1, 2},
 {"ok_bool_true",                       2, 0},
 {"ok_bool_true_exact",                 2, 1},
 {"ok_bool_false",                     14, 0},
 {"ok_uint64_max",                      3, 0},
 {"ok_uint64_max_one_short",            3, 2},
 {"ok_none_prints_null",                4, 0},
 {"ok_none_exact_fit",                  4, 1},
 {"ok_none_one_short",                  4, 2},
 {"ok_unknown_type_99",                 5, 0},
 {"ok_unknown_type_99_exact",           5, 1},
 {"ok_empty_string",                    6, 0},
 {"ok_empty_string_exact",              6, 1},
 {"ok_empty_string_buflen_1",           6, 4},
 {"ok_long_string_5000",                7, 0},
 {"ok_long_string_5000_exact",          7, 1},
 {"ok_long_string_5000_one_short",      7, 2},
 {"ok_long_string_buflen_1",            7, 4},
 {"ok_percent_conversions_in_value",    8, 0},
 {"ok_percent_conversions_exact",       8, 1},
 {"ok_char",                            9, 0},
 {"ok_int16_negative",                 10, 0},
 {"ok_string_26_chars",                11, 0},
 {"ok_string_26_chars_exact",          11, 1},
 {"ok_string_26_chars_one_short",      11, 2},
 {"ok_string_set_null",                12, 0},
 {"ok_string_set_null_exact",          12, 1},
 {"ok_bytes",                          13, 0},
 {"ok_bytes_exact",                    13, 1},
 {"ok_bytes_one_short",                13, 2},
 {"ok_uint32_max",                     15, 0},
 {"ok_int64_min",                      16, 0},
 {"ok_int64_min_exact",                16, 1},
 /* wrong behaviour on the original (stay failing) */
 {"spec_buflen_2_pow_32_writes_nothing", 0, 6},
 {"spec_buflen_2_pow_32_plus_5_cut",     0, 7},
 {"spec_long_string_buflen_2_pow_32",    8, 6},
 {"spec_buflen_2_pow_31_not_terminated", 0, 8},
 {NULL, 0, 0}
};
