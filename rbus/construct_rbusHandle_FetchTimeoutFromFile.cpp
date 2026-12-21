/*
 * TEST CASES / CONSTRUCTOR: construct_rbusHandle_FetchTimeoutFromFile
 *
 * rbusHandle_FetchTimeoutFromFile(fileName, defaultTimeout): reads the FIRST line (at most 24 characters, fgets into buf[25]) of the file, parses it with strtof as a number of seconds and
 * returns it in milliseconds ((uint32_t)(seconds * 1000)) when a number was read (endptr != buf), there was no overflow (errno != ERANGE), it is > 0 and <= UINT32_MAX / 1000; in every
 * other case (no file, directory, unreadable, empty, text, zero, negative, NaN, infinity, too large) the defaultTimeout is returned unchanged.
 * Inputs crossed: numbers (integers, fractions, exponent, hex, sign, leading spaces up to 23 / 24, trailing text, newline or none), zero / negative / NaN / inf / out of range / ERANGE
 * both ways, content with an embedded NUL, a 24-character first line, empty file, missing file, directory, unreadable file, a 5000-character path, NULL fileName, default 0 / 1 / 777 /
 * UINT32_MAX. Case files are written by the runner in a private temp directory.
 * Expected (CORRECT behaviour): `want` of each row, written by hand from the rule above (the value after the leading blanks, in whole milliseconds).
 * spec_* rows are wrong behaviour of the original that does not abort: a positive value that is smaller than one millisecond gives 0 (like "no timeout") instead of a usable value, a value
 * after 24 or more leading blanks is lost because only 24 characters are read, and the float arithmetic loses whole milliseconds for large values.
 * No array overflow / underflow: fgets is bounded by sizeof(buf).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define U32MAX 4294967295u
/* {name, content, clen, mode, default, want} */
ftf_case_t ftf_suite[] = {
 {"ok_integer",                        "5",            -1, 0, 777, 5000},
 {"ok_integer_newline",                "30\n",         -1, 0, 777, 30000},
 {"ok_fraction",                       "0.5",          -1, 0, 777, 500},
 {"ok_fraction_newline",               "2.5\n",        -1, 0, 777, 2500},
 {"ok_one_millisecond",                "0.001",        -1, 0, 777, 1},
 {"ok_1_001",                          "1.001",        -1, 0, 777, 1001},
 {"ok_3600_123",                       "3600.123",     -1, 0, 777, 3600123},
 {"ok_100000_seconds_exact",           "100000",       -1, 0, 777, 100000000},
 {"ok_leading_spaces",                 "   7",         -1, 0, 777, 7000},
 {"ok_leading_spaces_23",              "                       3", -1, 0, 777, 3000},
 {"ok_plus_sign",                      "+4",           -1, 0, 777, 4000},
 {"ok_exponent",                       "1e3",          -1, 0, 777, 1000000},
 {"ok_hex",                            "0x10",         -1, 0, 777, 16000},
 {"ok_trailing_text",                  "6abc",         -1, 0, 777, 6000},
 {"ok_number_then_second_line",        "8\n99\n",      -1, 0, 777, 8000},
 {"ok_embedded_nul_after_number",      "5\0abc",        5, 0, 777, 5000},
 {"ok_first_line_24_chars",            "2.50000000000000000000000", -1, 0, 777, 2500},
 {"ok_long_line_number_cut_at_24",     "2.5000000000000000000000000000", -1, 0, 777, 2500},
 {"ok_default_returned_missing_file",  "",             -1, 1, 777, 777},
 {"ok_default_0_missing_file",         "",             -1, 1, 0, 0},
 {"ok_default_max_missing_file",       "",             -1, 1, U32MAX, U32MAX},
 {"ok_empty_file",                     "",             -1, 0, 777, 777},
 {"ok_zero",                           "0",            -1, 0, 777, 777},
 {"ok_zero_fraction",                  "0.0",          -1, 0, 777, 777},
 {"ok_negative",                       "-3",           -1, 0, 777, 777},
 {"ok_text",                           "abc",          -1, 0, 777, 777},
 {"ok_blank_first_line",               "\n5\n",        -1, 0, 777, 777},
 {"ok_nan",                            "nan",          -1, 0, 777, 777},
 {"ok_inf",                            "inf",          -1, 0, 777, 777},
 {"ok_too_large_4294968",              "4294968",      -1, 0, 777, 777},
 {"ok_too_large_1e10",                 "1e10",         -1, 0, 777, 777},
 {"ok_erange_1e999",                   "1e999",        -1, 0, 777, 777},
 {"ok_erange_underflow_1e_999",        "1e-999",       -1, 0, 777, 777},
 {"ok_24_digit_number_too_large",      "100000000000000000000000", -1, 0, 777, 777},
 {"ok_directory",                      "",             -1, 2, 777, 777},
 {"ok_unreadable_file",                "5",            -1, 4, 777, 777},
 {"ok_path_of_5000_characters",        "",             -1, 5, 777, 777},
 {"ok_null_file_name",                 "",             -1, 3, 777, 777},
 /* wrong behaviour on the original (stay failing) */
 {"spec_positive_below_1ms_is_zero",   "0.0004",       -1, 0, 777, 777},
 {"spec_leading_spaces_24_value_lost", "                        3", -1, 0, 777, 3000},
 {"spec_precision_99999_9",            "99999.9",      -1, 0, 777, 99999900},
 {NULL, NULL, 0, 0, 0, 0}
};
