/*
 * INPUT CONSTRUCTOR: construct_completion
 *
 * completion(buf, lc) is the linenoise Tab callback of rbuscli: it tokenizes the typed line on ' ' (first 3 tokens), looks the token up in a keyword
 * list with find_completion() and appends the rest of the keyword to a copy of the WHOLE line (buffer len + 32) with strcat.
 * Inputs crossed: every position (1st / 2nd / 3rd token), prefixes of the first 14 keywords and of the keywords after them (find_completion is
 * called with count 14 for a list of 30), the reg / log / set second and third word lists, unknown words, four tokens, trailing / leading / repeated
 * spaces, a 300 character token, a long middle word and a NULL buffer.
 * Expected (CORRECT behaviour): every keyword of the list can be completed; the completion applies to the word being typed, i.e. none when the line
 * ends with a space or already holds more than three words; the completed line is buf + the rest of the keyword (never past len + 32 bytes);
 * a NULL buffer is not a valid input (linenoise never passes it). Rows with last = 1 break the original (crash): they run LAST.
 */
#include "common.h"

#define A10 "aaaaaaaaaa"
#define A100 A10 A10 A10 A10 A10 A10 A10 A10 A10 A10
#define LONG200 A100 A100
#define LONG300 A100 A100 A100

/* name, buf, buf_null, want, last */
cmp_case_t completion_suite[] = {
	{ "empty", "", 0, NULL, 0 },
	{ "only_spaces", "   ", 0, NULL, 0 },
	{ "g_to_get", "g", 0, "get", 0 },
	{ "s_to_set", "s", 0, "set", 0 },
	{ "se_to_set", "se", 0, "set", 0 },
	{ "set_to_setc", "set", 0, "setc", 0 },
	{ "a_to_add", "a", 0, "add", 0 },
	{ "d_to_del", "d", 0, "del", 0 },
	{ "disc_to_disca", "disc", 0, "disca", 0 },
	{ "getr_complete", "getr", 0, NULL, 0 },
	{ "sub_to_subint", "sub", 0, "subint", 0 },
	{ "rawdatas_to_rawdatasub", "rawdatas", 0, "rawdatasub", 0 },
	{ "rawdatau_to_rawdataunsub", "rawdatau", 0, "rawdataunsub", 0 },
	{ "uns_to_unsub", "uns", 0, "unsub", 0 },
	{ "as_to_asub", "as", 0, "asub", 0 },
	{ "method__to_method_no", "method_", 0, "method_no", 0 },
	{ "re_to_reg", "re", 0, "reg", 0 },
	{ "lo_to_log", "lo", 0, "log", 0 },
	{ "q_to_quit", "q", 0, "quit", 0 },
	{ "h_to_help", "h", 0, "help", 0 },
	{ "unknown_command", "xyz", 0, NULL, 0 },
	{ "reg_p", "reg p", 0, "reg prop", 0 },
	{ "reg_e", "reg e", 0, "reg event", 0 },
	{ "reg_prop_complete", "reg prop", 0, NULL, 0 },
	{ "log_d", "log d", 0, "log debug", 0 },
	{ "log_i", "log i", 0, "log info", 0 },
	{ "log_w", "log w", 0, "log warn", 0 },
	{ "get_p_no_second_list", "get p", 0, NULL, 0 },
	{ "set_a_s", "set a s", 0, "set a string", 0 },
	{ "set_a_u", "set a u", 0, "set a uint", 0 },
	{ "set_a_in", "set a in", 0, "set a int", 0 },
	{ "set_a_int_to_int8", "set a int", 0, "set a int8", 0 },
	{ "set_a_int64_complete", "set a int64", 0, NULL, 0 },
	{ "set_a_zz", "set a zz", 0, NULL, 0 },
	{ "get_a_b_not_set", "get a b", 0, NULL, 0 },
	{ "method_va_a_b", "method_va a b", 0, NULL, 0 },
	{ "four_tokens_set_a_int_x", "set a int x", 0, NULL, 0 },
	{ "four_tokens_set_a_s_x", "set a s x", 0, NULL, 0 },
	{ "trailing_space_set", "set ", 0, NULL, 0 },
	{ "trailing_space_get", "get ", 0, NULL, 0 },
	{ "trailing_space_reg", "reg ", 0, NULL, 0 },
	{ "leading_spaces", "  g", 0, "  get", 0 },
	{ "spaces_between", "reg   p", 0, "reg   prop", 0 },
	{ "long_token_300", LONG300, 0, NULL, 0 },
	{ "long_middle_then_s", "set " LONG200 " s", 0, "set " LONG200 " string", 0 },
	{ "crash_buf_null", NULL, 1, NULL, 1 },
	{ NULL }
};
