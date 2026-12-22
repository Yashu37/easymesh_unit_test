/*
 * TEST CASES / CONSTRUCTOR: construct_rtMessage_SetUInt64
 *
 * rtMessage_SetUInt64(message, name, value): NULL message or NULL name returns RT_ERROR_INVALID_ARG; otherwise the value is written as a decimal STRING (snprintf "%" PRIu64 into the local
 * char buf[32], at most 20 digits + NUL) and added to the message's JSON object under name; RT_OK.
 * Each row (su_case_t: scenario, name kind, value, second value): 0, 1, 9, 10, 4294967295, 4294967296, 2^63, 2^63 - 1, 10^19, 18446744073709551615 (the longest, 20 digits) and 1844674407370955161;
 * names "value", empty, 10000 characters, a quote and a backslash, UTF-8, "a.b"; NULL message; NULL name; two sets of one name; two different names; a message that already holds other fields;
 * and the serialized JSON text.
 * Expected (CORRECT behaviour): rtMessage_GetUInt64 returns exactly the value and rtMessage_GetString the decimal text (no truncation, no sign); the message holds one field per name set;
 * a NULL argument returns RT_ERROR_INVALID_ARG and changes nothing; a second set of the same name replaces the first value; the serialized JSON is valid and carries the exact decimal text.
 * IMPORTANT: none - the longest text (UINT64_MAX, 20 characters) fits buf[32] with 11 bytes to spare, and snprintf is bounded by sizeof(buf). spec_* rows are wrong behaviour that does not abort:
 * cJSON_AddItemToObject appends, so setting the same name again leaves BOTH fields in the object and every reader (rtMessage_GetUInt64 / GetString) keeps seeing the FIRST value.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "common.h"

#define MAXV 18446744073709551615ULL
/* {name, scn, namek, v, v2} */
su_case_t su_suite[] = {
 {"ok_value_0",                          1, 0, 0ULL,                    0},
 {"ok_value_1",                          1, 0, 1ULL,                    0},
 {"ok_value_9",                          1, 0, 9ULL,                    0},
 {"ok_value_10",                         1, 0, 10ULL,                   0},
 {"ok_value_uint32_max",                 1, 0, 4294967295ULL,           0},
 {"ok_value_2_pow_32",                   1, 0, 4294967296ULL,           0},
 {"ok_value_int64_max",                  1, 0, 9223372036854775807ULL,  0},
 {"ok_value_2_pow_63",                   1, 0, 9223372036854775808ULL,  0},
 {"ok_value_1e19",                       1, 0, 10000000000000000000ULL, 0},
 {"ok_value_19_digits",                  1, 0, 1844674407370955161ULL,  0},
 {"ok_value_uint64_max_20_digits",       1, 0, MAXV,                    0},
 {"ok_name_empty",                       1, 1, 12345ULL,                0},
 {"ok_name_10000_chars",                 1, 2, MAXV,                    0},
 {"ok_name_quote_and_backslash",         1, 3, MAXV,                    0},
 {"ok_name_utf8",                        1, 4, 77ULL,                   0},
 {"ok_name_with_dot",                    1, 5, 77ULL,                   0},
 {"ok_null_message",                     2, 0, 5ULL,                    0},
 {"ok_null_name",                        3, 0, 5ULL,                    0},
 {"ok_two_names",                        5, 0, 11ULL,                   MAXV},
 {"ok_message_with_other_fields",        6, 0, MAXV,                    0},
 {"ok_serialized_json_exact_text",       7, 0, MAXV,                    0},
 {"ok_serialized_json_zero",             7, 0, 0ULL,                    0},
 /* wrong behaviour that does not abort (stay failing) */
 {"spec_set_twice_first_value_kept",     4, 0, 1ULL,                    2ULL},
 {"spec_set_twice_max_then_zero",        4, 0, MAXV,                    0ULL},
 {NULL, 0, 0, 0, 0}
};
