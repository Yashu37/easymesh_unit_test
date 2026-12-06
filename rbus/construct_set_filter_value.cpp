/*
 * INPUT CONSTRUCTOR: construct_set_filter_value
 *
 * set_filter_value(arg, value) guesses the type of the filter argument typed on the rbuscli command line:
 * whole-string int32 -> INT32, whole-string number -> SINGLE, true/false (any case) -> BOOLEAN, else STRING.
 * Inputs crossed: ints (sign, limits, surrounding spaces, overflow past int32), floats (dot, exponent, hex),
 * numbers followed by junk, true/false in every case / with spaces / with trailing text, plain, empty,
 * long (36 and 400 chars) and format-character strings and a NULL arg.
 * Expected (CORRECT behaviour): the guess must apply to the WHOLE argument (the int and float branches already
 * check that, the bool branch must too) and an integer that does not fit int32 must not be stored as a wrapped
 * INT32.  A NULL arg (rbuscli passes argv[4], NULL for `sub <name> <op>`) must be ignored: no crash, value untouched.  Rows with last = 1 break the original
 * (crash): they run LAST.
 */
#include "common.h"

#define A10 "aaaaaaaaaa"
#define A100 A10 A10 A10 A10 A10 A10 A10 A10 A10 A10
#define LONG400 A100 A100 A100 A100

/* name, arg, arg_null, value_null, want_type, want_i, want_f, want_b, last */
sfv_case_t set_filter_value_suite[] = {
	{ "int_zero", "0", 0, 0, 'I', 0LL, 0, 0, 0 },
	{ "int_positive", "42", 0, 0, 'I', 42LL, 0, 0, 0 },
	{ "int_negative", "-42", 0, 0, 'I', -42LL, 0, 0, 0 },
	{ "int_plus_sign", "+7", 0, 0, 'I', 7LL, 0, 0, 0 },
	{ "int_max", "2147483647", 0, 0, 'I', 2147483647LL, 0, 0, 0 },
	{ "int_min", "-2147483648", 0, 0, 'I', -2147483648LL, 0, 0, 0 },
	{ "int_leading_space", "  12", 0, 0, 'I', 12LL, 0, 0, 0 },
	{ "int_trailing_space", "12  ", 0, 0, 'I', 12LL, 0, 0, 0 },
	{ "int_both_space", " 12 ", 0, 0, 'I', 12LL, 0, 0, 0 },
	{ "int_overflow_pos", "2147483648", 0, 0, 'F', 0LL, 2147483648.0, 0, 0 },
	{ "int_overflow_big", "99999999999", 0, 0, 'F', 0LL, 99999999999.0, 0, 0 },
	{ "int_overflow_neg", "-2147483649", 0, 0, 'F', 0LL, -2147483649.0, 0, 0 },
	{ "float_simple", "1.5", 0, 0, 'F', 0LL, 1.5, 0, 0 },
	{ "float_negative", "-0.25", 0, 0, 'F', 0LL, -0.25, 0, 0 },
	{ "float_leading_dot", ".5", 0, 0, 'F', 0LL, 0.5, 0, 0 },
	{ "float_exponent", "1e3", 0, 0, 'F', 0LL, 1000.0, 0, 0 },
	{ "float_trailing_dot", "3.", 0, 0, 'F', 0LL, 3.0, 0, 0 },
	{ "float_hex", "0x10", 0, 0, 'F', 0LL, 16.0, 0, 0 },
	{ "float_trailing_space", "2.5 ", 0, 0, 'F', 0LL, 2.5, 0, 0 },
	{ "int_then_junk", "12abc", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "int_space_junk", "12 34", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "float_then_junk", "1.5x", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "bool_true", "true", 0, 0, 'B', 0LL, 0, 1, 0 },
	{ "bool_false", "false", 0, 0, 'B', 0LL, 0, 0, 0 },
	{ "bool_TRUE", "TRUE", 0, 0, 'B', 0LL, 0, 1, 0 },
	{ "bool_FALSE", "FALSE", 0, 0, 'B', 0LL, 0, 0, 0 },
	{ "bool_mixed_case", "tRuE", 0, 0, 'B', 0LL, 0, 1, 0 },
	{ "bool_leading_space", "  true", 0, 0, 'B', 0LL, 0, 1, 0 },
	{ "bool_trailing_space", "false ", 0, 0, 'B', 0LL, 0, 0, 0 },
	{ "bool_trailing_newline", "true\n", 0, 0, 'B', 0LL, 0, 1, 0 },
	{ "bool_prefix_longer", "truee", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "bool_token_cut_at_6", "true1234567", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "bool_then_word", "true blah", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "bool_then_number", "false 0", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "string_plain", "hello", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "string_with_space", "hello world", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "string_36_char_token", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "string_400_char", LONG400, 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "string_empty", "", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "string_space_only", " ", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "string_sign_only", "-", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "string_dot_only", ".", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "string_format_chars", "%d%s%n", 0, 0, 'S', 0LL, 0, 0, 0 },
	{ "crash_arg_null", NULL, 1, 0, 'S', 0, 0, 0, 1 },
	{ NULL }
};
