/*
 * INPUT CONSTRUCTOR: construct_rbusValue_ToString
 *
 * char* rbusValue_ToString(v, buf, buflen) converts a value to text.  With buf == NULL it allocates (rt_calloc) the exact size and returns it;
 * with buf != NULL it writes into the caller's buffer of buflen bytes ("Parameters buf and buflen are optional and allow the caller to pass in a
 * buffer to write the string to", rbus_value.h).  Inputs crossed: every value type (bool, char, byte, int8..uint64, single, double, datetime in
 * UTC / west / east / year 0 / 5 digit year, string, empty string, bytes, empty bytes, none), each with a NULL buf, and a caller buffer that fits,
 * is truncated, is 1 byte, is 0 bytes; the same for bytes; and NULL string / NULL bytes values (rbusValue_SetString(v, NULL)).
 * Expected (CORRECT behaviour): the text of 'want'; RBUS_NONE -> NULL; with a caller buffer of buflen the result is 'want' cut to buflen-1
 * characters + NUL and NOTHING is written at or past buflen (buflen 0 -> nothing written at all); a NULL string / bytes value must not crash.
 * IMPORTANT array/string overflow: for RBUS_BYTES with a caller buffer the handler caps n to posWrite+1 but then writes 2*posWrite+1 characters
 * anyway (sprintf "%02X" loop), so any buflen < 2*len+1 overflows the caller's buffer.  Rows with last = 1 break the original: they run LAST.
 */
#include "common.h"

#define L10 "0123456789"
#define L100 L10 L10 L10 L10 L10 L10 L10 L10 L10 L10
#define LONG3000 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100 L100

static const unsigned char b3[3]  = { 0x01, 0x02, 0xAB };
static const unsigned char b10[10] = { 0,1,2,3,4,5,6,7,8,9 };

/* name, type, iv, dv, sv, bv, blen, dt[9], buf_mode, buflen, want, last */
rvts_case_t rvts_suite[] = {
	{ "alloc_bool_true", RBUS_BOOLEAN, 1LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "true", 0 },
	{ "alloc_bool_false", RBUS_BOOLEAN, 0LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "false", 0 },
	{ "alloc_int32_neg", RBUS_INT32, -12345LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "-12345", 0 },
	{ "alloc_int32_min", RBUS_INT32, -2147483648LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "-2147483648", 0 },
	{ "alloc_uint32_max", RBUS_UINT32, 4294967295LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "4294967295", 0 },
	{ "alloc_char", RBUS_CHAR, 65LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "A", 0 },
	{ "alloc_byte", RBUS_BYTE, 171LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "ab", 0 },
	{ "alloc_int8_min", RBUS_INT8, -128LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "-128", 0 },
	{ "alloc_uint8_max", RBUS_UINT8, 255LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "255", 0 },
	{ "alloc_int16_min", RBUS_INT16, -32768LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "-32768", 0 },
	{ "alloc_uint16_max", RBUS_UINT16, 65535LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "65535", 0 },
	{ "alloc_int64_min", RBUS_INT64, -9223372036854775808LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "-9223372036854775808", 0 },
	{ "alloc_uint64_max", RBUS_UINT64, -1LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "18446744073709551615", 0 },
	{ "alloc_single", RBUS_SINGLE, 0LL, 1.5, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "1.500000", 0 },
	{ "alloc_double", RBUS_DOUBLE, 0LL, 1.5, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "1.500000000000000", 0 },
	{ "alloc_string", RBUS_STRING, 0LL, 0, "hello", NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "hello", 0 },
	{ "alloc_string_empty", RBUS_STRING, 0LL, 0, "", NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "", 0 },
	{ "alloc_string_long", RBUS_STRING, 0LL, 0, LONG3000, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, LONG3000, 0 },
	{ "alloc_bytes", RBUS_BYTES, 0LL, 0, NULL, b3, 3, {0,0,0,0,0,0,0,0,0}, 0, 0, "0102AB", 0 },
	{ "alloc_bytes_empty", RBUS_BYTES, 0LL, 0, NULL, b3, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, "", 0 },
	{ "alloc_none", RBUS_NONE, 0LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, NULL, 0 },
	{ "alloc_datetime_utc", RBUS_DATETIME, 0LL, 0, NULL, NULL, 0, {120,0,5,6,7,8,0,0,0}, 0, 0, "2020-01-05T06:07:08Z", 0 },
	{ "alloc_datetime_west", RBUS_DATETIME, 0LL, 0, NULL, NULL, 0, {120,11,31,23,59,58,5,30,1}, 0, 0, "2020-12-31T23:59:58-05:30", 0 },
	{ "alloc_datetime_east", RBUS_DATETIME, 0LL, 0, NULL, NULL, 0, {120,0,5,6,7,8,1,0,0}, 0, 0, "2020-01-05T06:07:08+01:00", 0 },
	{ "alloc_datetime_year0", RBUS_DATETIME, 0LL, 0, NULL, NULL, 0, {0,3,4,5,6,7,0,0,0}, 0, 0, "0000-03-04T05:06:07Z", 0 },
	{ "alloc_datetime_year5_tz", RBUS_DATETIME, 0LL, 0, NULL, NULL, 0, {9000,0,5,6,7,8,1,0,0}, 0, 0, "10900-01-05T06:07:08+01:00", 0 },
	{ "buf_string_fits", RBUS_STRING, 0LL, 0, "hello", NULL, 0, {0,0,0,0,0,0,0,0,0}, 1, 64, "hello", 0 },
	{ "buf_string_trunc3", RBUS_STRING, 0LL, 0, "hello", NULL, 0, {0,0,0,0,0,0,0,0,0}, 1, 3, "hello", 0 },
	{ "buf_string_trunc1", RBUS_STRING, 0LL, 0, "hello", NULL, 0, {0,0,0,0,0,0,0,0,0}, 1, 1, "hello", 0 },
	{ "buf_string_len0", RBUS_STRING, 0LL, 0, "hello", NULL, 0, {0,0,0,0,0,0,0,0,0}, 1, 0, "hello", 0 },
	{ "buf_int32_fits", RBUS_INT32, 12345678LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 1, 64, "12345678", 0 },
	{ "buf_int32_trunc4", RBUS_INT32, 12345678LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 1, 4, "12345678", 0 },
	{ "buf_int32_len0", RBUS_INT32, 12345678LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 1, 0, "12345678", 0 },
	{ "buf_bool_trunc3", RBUS_BOOLEAN, 1LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 1, 3, "true", 0 },
	{ "buf_double_trunc8", RBUS_DOUBLE, 0LL, 1.5, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 1, 8, "1.500000000000000", 0 },
	{ "buf_datetime_trunc10", RBUS_DATETIME, 0LL, 0, NULL, NULL, 0, {120,0,5,6,7,8,0,0,0}, 1, 10, "2020-01-05T06:07:08Z", 0 },
	{ "buf_bytes_fits", RBUS_BYTES, 0LL, 0, NULL, b3, 3, {0,0,0,0,0,0,0,0,0}, 1, 64, "0102AB", 0 },
	{ "buf_bytes_exact7", RBUS_BYTES, 0LL, 0, NULL, b3, 3, {0,0,0,0,0,0,0,0,0}, 1, 7, "0102AB", 0 },
	{ "crash_bytes_buf5", RBUS_BYTES, 0LL, 0, NULL, b3, 3, {0,0,0,0,0,0,0,0,0}, 1, 5, "0102AB", 1 },
	{ "crash_bytes_buf1", RBUS_BYTES, 0LL, 0, NULL, b3, 3, {0,0,0,0,0,0,0,0,0}, 1, 1, "0102AB", 1 },
	{ "crash_bytes_buf0", RBUS_BYTES, 0LL, 0, NULL, b3, 3, {0,0,0,0,0,0,0,0,0}, 1, 0, "0102AB", 1 },
	{ "crash_bytes10_buf16", RBUS_BYTES, 0LL, 0, NULL, b10, 10, {0,0,0,0,0,0,0,0,0}, 1, 16, "00010203040506070809", 1 },
	{ "crash_string_null", RBUS_STRING, 0LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, NULL, 1 },
	{ "crash_bytes_null", RBUS_BYTES, 0LL, 0, NULL, NULL, 0, {0,0,0,0,0,0,0,0,0}, 0, 0, NULL, 1 },
	{ NULL }
};
