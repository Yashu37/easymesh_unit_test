/*
 * INPUT CONSTRUCTOR: construct_hints
 *
 * hints(buf, &color, &bold) is the linenoise hint callback of rbuscli: it tokenizes the typed line on ' ' (first 4 tokens, tokens[4]), looks the
 * command up with strcmp and returns the usage text for the next word (a string literal) and sets color 35 / bold 0 when there is a hint.
 * Inputs crossed: every kind of 1st-word hint (28 commands, one row per command except the four that repeat another's text), commands without a hint,
 * 2nd / 3rd / 4th word hints, five tokens, a 300 character token, empty / blank / leading / repeated spaces, and a NULL buf / color / bold.
 * Expected (CORRECT behaviour): the hint of the table row for the number of words typed, NULL when there is none (color and bold untouched);
 * more words than any command takes (five tokens) -> no hint; a NULL buf -> no hint; a NULL color / bold must be ignored (the hint is still returned).
 * The tokens[4] array is guarded by num < 4 and line has len + 32 bytes of room.  Rows with last = 1 break the original (crash): they run LAST.
 */
#include "common.h"

#define A10 "aaaaaaaaaa"
#define A100 A10 A10 A10 A10 A10 A10 A10 A10 A10 A10
#define LONG300 A100 A100 A100

/* name, buf, buf_null, color_null, bold_null, want, last */
hnt_case_t hints_suite[] = {
	{ "one_get", "get", 0, 0, 0, " path", 0 },
	{ "one_set", "set", 0, 0, 0, " parameter type value", 0 },
	{ "one_setc", "setc", 0, 0, 0, " component [sessionid]", 0 },
	{ "one_add", "add", 0, 0, 0, " table", 0 },
	{ "one_del", "del", 0, 0, 0, " row", 0 },
	{ "one_getn", "getn", 0, 0, 0, " path", 0 },
	{ "one_discc", "discc", 0, 0, 0, " element", 0 },
	{ "one_disce", "disce", 0, 0, 0, " component", 0 },
	{ "one_discw", "discw", 0, 0, 0, " expression", 0 },
	{ "one_reg", "reg", 0, 0, 0, " type(prop,table,event,method) name", 0 },
	{ "one_unreg", "unreg", 0, 0, 0, " type(prop,table,event,method) name", 0 },
	{ "one_sub", "sub", 0, 0, 0, " event [operator value initialValue]", 0 },
	{ "one_subint", "subint", 0, 0, 0, " event interval [duration] [initialValue]", 0 },
	{ "one_rawdatasub", "rawdatasub", 0, 0, 0, " event", 0 },
	{ "one_rawdataunsub", "rawdataunsub", 0, 0, 0, " event", 0 },
	{ "one_unsub", "unsub", 0, 0, 0, " event [operator value]", 0 },
	{ "one_unsubint", "unsubint", 0, 0, 0, " event interval [duration]", 0 },
	{ "one_asub", "asub", 0, 0, 0, " event [operator value]", 0 },
	{ "one_pub", "pub", 0, 0, 0, " event [data]", 0 },
	{ "one_method_va", "method_va", 0, 0, 0, " methodname parameter type value", 0 },
	{ "one_method_na", "method_na", 0, 0, 0, " methodname parameter", 0 },
	{ "one_method_no", "method_no", 0, 0, 0, " methodname", 0 },
	{ "one_log", "log", 0, 0, 0, " level(debug|info|warn|error|fatal|event)", 0 },
	{ "one_help", "help", 0, 0, 0, " [command]", 0 },
	{ "one_disca_no_hint", "disca", 0, 0, 0, NULL, 0 },
	{ "one_quit_no_hint", "quit", 0, 0, 0, NULL, 0 },
	{ "one_unknown_xyz", "xyz", 0, 0, 0, NULL, 0 },
	{ "one_uppercase_GET", "GET", 0, 0, 0, NULL, 0 },
	{ "empty", "", 0, 0, 0, NULL, 0 },
	{ "only_spaces", "   ", 0, 0, 0, NULL, 0 },
	{ "two_set", "set a", 0, 0, 0, " type(string,int,uint,boolean,...) value", 0 },
	{ "two_getn", "getn a", 0, 0, 0, " nextLevel(true|false)", 0 },
	{ "two_reg", "reg a", 0, 0, 0, " name", 0 },
	{ "two_method_va", "method_va a", 0, 0, 0, " parameter type value", 0 },
	{ "two_method_na", "method_na a", 0, 0, 0, " parameter", 0 },
	{ "two_get_no_hint", "get a", 0, 0, 0, NULL, 0 },
	{ "three_set", "set a b", 0, 0, 0, " value", 0 },
	{ "three_method_va", "method_va a b", 0, 0, 0, " type(string,int,uint,boolean,...) value", 0 },
	{ "three_get_no_hint", "get a b", 0, 0, 0, NULL, 0 },
	{ "four_method_va", "method_va a b c", 0, 0, 0, " value", 0 },
	{ "four_set_no_hint", "set a int v", 0, 0, 0, NULL, 0 },
	{ "five_tokens_method_va", "method_va a b c d", 0, 0, 0, NULL, 0 },
	{ "long_token_300", LONG300, 0, 0, 0, NULL, 0 },
	{ "two_set_long_second", "set " LONG300, 0, 0, 0, " type(string,int,uint,boolean,...) value", 0 },
	{ "leading_spaces_get", "  get", 0, 0, 0, " path", 0 },
	{ "spaces_between_set_a", "set   a", 0, 0, 0, " type(string,int,uint,boolean,...) value", 0 },
	{ "crash_buf_null", NULL, 1, 0, 0, NULL, 1 },
	{ "crash_color_null", "get", 0, 1, 0, " path", 1 },
	{ "crash_bold_null", "get", 0, 0, 1, " path", 1 },
	{ NULL }
};
