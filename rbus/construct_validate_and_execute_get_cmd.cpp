/*
 * INPUT CONSTRUCTOR: construct_validate_and_execute_get_cmd
 *
 * validate_and_execute_get_cmd(argc, argv) is `rbuscli getvalues <name> [<name> ...]` (and the short `-g <name>`): it copies argv[2..argc) into
 * the local pInputParam[RBUS_CLI_MAX_PARAM = 25]; for ONE name it looks at the LAST character (pInputParam[0][strlen - 1] == '.') and for '*' to
 * decide between rbus_get (plain name) and rbus_getExt (wildcard / several names), then prints the values.
 * Inputs crossed: argc 1 / 2 (no name), -g with two names, one plain name, a 1 character name, a name ending in '.', containing '*', a 3000
 * character name, the EMPTY name, a NULL argv[2], 2 / 3 / 24 / 25 names, 26 .. 1000 names, rbus_open failing, rbus_get / rbus_getExt failing or
 * returning no values; for getvalues and for -g.
 * Expected (CORRECT behaviour): no name, or -g with several names -> "Invalid arguments. Please see the help"; rbus_open failing -> nothing; an
 * empty / NULL single name -> "Invalid arguments" and NO library call; a plain single name -> rbus_get(name); a wildcard single name with -g ->
 * nothing, with getvalues -> rbus_getExt(1 name); several names -> rbus_getExt(n names, exactly the argv strings); the values are printed
 * ("%s" for -g, the 4 line "Parameter n" block otherwise) or "Failed to get the data. Error : rc"; MORE than 25 names must NOT write past
 * pInputParam (the library may get at most 25, or none).
 * IMPORTANT array overflow: the copy loop is bounded only by argc - 2, so 26 or more names write past the 25 entry stack array.
 * IMPORTANT string underflow: for an empty single name strlen is 0 and the handler reads pInputParam[0][-1], the byte BEFORE the string.
 * Several names with ANY empty / NULL one (bad_at / bad_str) -> "Invalid arguments" and NO library call (the original passes the bad name on to rbus_getExt()).
 * Rows with last = 1 break the original (crash): they run LAST and UNFORKED.
 */
#include "common.h"

#define A10 "aaaaaaaaaa"
#define A100 A10 A10 A10 A10 A10 A10 A10 A10 A10 A10
#define A1000 A100 A100 A100 A100 A100 A100 A100 A100 A100 A100

/* name, argc (argv[0]=rbuscli, argv[1]=cmd, then argc-2 names), cmd, name text (NULL = NULL argv[2]), open_ok, rbus_get rc, rbus_getExt rc, getExt n values, last */
vgc_case_t validate_and_execute_get_cmd_suite[] = {
	{ "invalid_argc1", 1, "getvalues", "Device.X", 1, 0, 0, 0, 0 },
	{ "invalid_argc2_no_name", 2, "getvalues", "Device.X", 1, 0, 0, 0, 0 },
	{ "invalid_g_two_names", 4, "-g", "Device.X", 1, 0, 0, 0, 0 },
	{ "open_fails_1", 3, "getvalues", "Device.X", 0, 0, 0, 0, 0 },
	{ "open_fails_30", 32, "getvalues", "Device.X", 0, 0, 0, 0, 0 },
	{ "get_one_ok", 3, "getvalues", "Device.X.Y", 1, 0, 0, 0, 0 },
	{ "get_one_fails", 3, "getvalues", "Device.X.Y", 1, 3, 0, 0, 0 },
	{ "get_g_one_ok", 3, "-g", "Device.X.Y", 1, 0, 0, 0, 0 },
	{ "get_one_char_name", 3, "getvalues", "a", 1, 0, 0, 0, 0 },
	{ "get_long_name_3000", 3, "getvalues", A1000 A1000 A1000, 1, 0, 0, 0, 0 },
	{ "wild_dot_two_values", 3, "getvalues", "Device.X.", 1, 0, 0, 2, 0 },
	{ "wild_star_three_values", 3, "getvalues", "Device.*.Y", 1, 0, 0, 3, 0 },
	{ "wild_dot_g_returns_nothing", 3, "-g", "Device.X.", 1, 0, 0, 2, 0 },
	{ "wild_star_g_returns_nothing", 3, "-g", "Device.*.Y", 1, 0, 0, 2, 0 },
	{ "wild_getext_fails", 3, "getvalues", "Device.X.", 1, 0, 4, 0, 0 },
	{ "wild_getext_no_values", 3, "getvalues", "Device.X.", 1, 0, 0, 0, 0 },
	{ "multi_2_names", 4, "getvalues", "Device.X", 1, 0, 0, 2, 0 },
	{ "multi_3_names", 5, "getvalues", "Device.X", 1, 0, 0, 3, 0 },
	{ "multi_24_names", 26, "getvalues", "Device.X", 1, 0, 0, 1, 0 },
	{ "multi_25_names_exact_full", 27, "getvalues", "Device.X", 1, 0, 0, 1, 0 },
	{ "multi_2_names_getext_fails", 4, "getvalues", "Device.X", 1, 0, 5, 0, 0 },
	{ "crash_names_26", 28, "getvalues", "Device.X", 1, 0, 0, 0, 1 },
	{ "crash_names_27", 29, "getvalues", "Device.X", 1, 0, 0, 0, 1 },
	{ "crash_names_30", 32, "getvalues", "Device.X", 1, 0, 0, 0, 1 },
	{ "crash_names_50", 52, "getvalues", "Device.X", 1, 0, 0, 0, 1 },
	{ "crash_names_75", 77, "getvalues", "Device.X", 1, 0, 0, 0, 1 },
	{ "crash_names_1000", 1002, "getvalues", "Device.X", 1, 0, 0, 0, 1 },
	{ "crash_empty_name", 3, "getvalues", "", 1, 0, 0, 0, 1 },
	{ "crash_empty_name_g", 3, "-g", "", 1, 0, 0, 0, 1 },
	{ "crash_null_name", 3, "getvalues", NULL, 1, 0, 0, 0, 1 },
	{ "crash_null_name_g", 3, "-g", NULL, 1, 0, 0, 0, 1 },
	{ "multi_bad_empty_first", 4, "getvalues", "Device.X", 1, 0, 0, 2, 0, 2, "" },
	{ "multi_bad_empty_last", 4, "getvalues", "Device.X", 1, 0, 0, 2, 0, 3, "" },
	{ "multi_bad_empty_middle", 5, "getvalues", "Device.X", 1, 0, 0, 3, 0, 3, "" },
	{ "multi_bad_null_first", 4, "getvalues", "Device.X", 1, 0, 0, 2, 0, 2, NULL },
	{ "multi_bad_null_last", 4, "getvalues", "Device.X", 1, 0, 0, 2, 0, 3, NULL },
	{ "multi_bad_empty_25th", 27, "getvalues", "Device.X", 1, 0, 0, 1, 0, 26, "" },
	{ NULL }
};
