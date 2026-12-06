/*
 * INPUT CONSTRUCTOR: construct_validate_and_execute_open_n_close_direct_cmd
 *
 * validate_and_execute_open_n_close_direct_cmd(argc, argv, isOpen) is `rbuscli opend <name>` / `rbuscli closed <name>`: it needs exactly one
 * parameter, then looks at the LAST character of argv[2] (pInputParam[0][strlen - 1] == '.') and for a '*', and opens / closes the direct
 * connection and keeps it in gDirectHandlesHash.
 * Inputs crossed: argc 1 / 2 / 3 / 4 / 5 (0, 1, 2, 3 parameters), a valid name, a 1 character name, a name ending in '.', containing '*', just
 * "." and "*", a 3000 character name, the EMPTY name, a NULL argv[2], opening that fails, closing that is found / fails / is not found, and
 * rbus_open failing; for both isOpen = true and false.
 * Expected (CORRECT behaviour): wrong parameter count, empty / NULL name, name ending in '.' or containing '*' -> "Invalid arguments. Please see
 * the help" and NO library call; rbus_open failing -> nothing printed; open ok -> hash holds the name, nothing printed; open fails -> "Failed to open
 * direct connection to <name>"; close of a known name -> library close, name removed from the hash (or "Failed to close direct connection to
 * <name>" and kept); close of an unknown name -> "Failed to find direct connection to <name>".
 * IMPORTANT string underflow: for an empty name strlen is 0 and the handler reads pInputParam[0][-1], the byte BEFORE the string.  Rows with
 * last = 1 break the original (crash): they run LAST and UNFORKED.
 */
#include "common.h"

#define A10 "aaaaaaaaaa"
#define A100 A10 A10 A10 A10 A10 A10 A10 A10 A10 A10
#define A1000 A100 A100 A100 A100 A100 A100 A100 A100 A100 A100

/* name, argc, argv[2] text (NULL = NULL pointer), isOpen, rbus_open ok, lib rc, name already in hash, last */
vdc_case_t validate_and_execute_open_n_close_direct_cmd_suite[] = {
	{ "open_valid", 3, "Device.X.Y", 1, 1, 0, 0, 0 },
	{ "open_valid_lib_fails", 3, "Device.X.Y", 1, 1, 3, 0, 0 },
	{ "open_one_char", 3, "a", 1, 1, 0, 0, 0 },
	{ "open_already_in_hash", 3, "Device.X.Y", 1, 1, 0, 1, 0 },
	{ "open_trailing_dot", 3, "Device.X.", 1, 1, 0, 0, 0 },
	{ "open_dot_only", 3, ".", 1, 1, 0, 0, 0 },
	{ "open_star_middle", 3, "Device.*.Y", 1, 1, 0, 0, 0 },
	{ "open_star_only", 3, "*", 1, 1, 0, 0, 0 },
	{ "open_long_3000", 3, A1000 A1000 A1000, 1, 1, 0, 0, 0 },
	{ "open_argc1", 1, "Device.X.Y", 1, 1, 0, 0, 0 },
	{ "open_argc2_no_param", 2, "Device.X.Y", 1, 1, 0, 0, 0 },
	{ "open_argc4_two_params", 4, "Device.X.Y", 1, 1, 0, 0, 0 },
	{ "open_argc5_three_params", 5, "Device.X.Y", 1, 1, 0, 0, 0 },
	{ "open_rbus_open_fails", 3, "Device.X.Y", 1, 0, 0, 0, 0 },
	{ "close_found", 3, "Device.X.Y", 0, 1, 0, 1, 0 },
	{ "close_found_lib_fails", 3, "Device.X.Y", 0, 1, 3, 1, 0 },
	{ "close_not_found", 3, "Device.X.Y", 0, 1, 0, 0, 0 },
	{ "close_one_char", 3, "a", 0, 1, 0, 0, 0 },
	{ "close_trailing_dot", 3, "Device.X.", 0, 1, 0, 1, 0 },
	{ "close_star", 3, "*", 0, 1, 0, 0, 0 },
	{ "close_long_3000", 3, A1000 A1000 A1000, 0, 1, 0, 0, 0 },
	{ "close_argc4_two_params", 4, "Device.X.Y", 0, 1, 0, 1, 0 },
	{ "close_rbus_open_fails", 3, "Device.X.Y", 0, 0, 0, 1, 0 },
	{ "crash_open_empty_name", 3, "", 1, 1, 0, 0, 1 },
	{ "crash_close_empty_name", 3, "", 0, 1, 0, 0, 1 },
	{ "crash_open_null_name", 3, NULL, 1, 1, 0, 0, 1 },
	{ "crash_close_null_name", 3, NULL, 0, 1, 0, 0, 1 },
	{ NULL }
};
