/*
 * INPUT CONSTRUCTOR: construct_execute_discover_component_cmd
 *
 * execute_discover_component_cmd(argc, argv) is `rbuscli disccomponents <element> [<element> ...]`: it copies argv[2..argc) into the local
 * pElementNames[RBUS_CLI_MAX_PARAM = 25] and calls rbus_discoverComponentName(handle, argc - 2, pElementNames, ...), then prints the
 * components.  Inputs crossed: argc 1 / 2 (no element), 3, 4, 24, 25 (exactly full), 26 .. 75 elements (interactive mode allows 75 arguments, the
 * command line any number), empty / 3000 char elements, a library call that fails / returns 0 / 2 components, and rbus_open failing.
 * Expected (CORRECT behaviour): up to 25 elements -> the library gets count = argc - 2 and exactly those argv strings, and the result is
 * printed ("Discovered components ..." + "None" or "Component n: name", or "Failed to discover components. Error Code = rc"); rbus_open failing
 * -> nothing printed and no library call; MORE than 25 elements must NOT write past pElementNames (the library may get at most 25, or none).
 * IMPORTANT array overflow: the copy loop is bounded only by argc - 2, so 26 or more elements write past the 25 entry stack array.  Rows with
 * last = 1 break the original (crash): they run LAST and UNFORKED.
 */
#include "common.h"

#define A10 "aaaaaaaaaa"
#define A100 A10 A10 A10 A10 A10 A10 A10 A10 A10 A10
#define A1000 A100 A100 A100 A100 A100 A100 A100 A100 A100 A100

/* name, argc (argv[0]=rbuscli argv[1]=disccomponents, then argc-2 elements), element template (e.g. "Device.X"), open_ok, lib rc, n components, last */
dcc_case_t execute_discover_component_cmd_suite[] = {
	{ "elements_0_argc2", 2, "Device.X", 1, 0, 0, 0 },
	{ "elements_minus1_argc1", 1, "Device.X", 1, 0, 0, 0 },
	{ "elements_1", 3, "Device.WiFi.", 1, 0, 0, 0 },
	{ "elements_1_two_components", 3, "Device.WiFi.", 1, 0, 2, 0 },
	{ "elements_2", 4, "Device.X", 1, 0, 1, 0 },
	{ "elements_3_lib_error", 5, "Device.X", 1, 3, 0, 0 },
	{ "elements_10", 12, "Device.X", 1, 0, 0, 0 },
	{ "elements_24", 26, "Device.X", 1, 0, 0, 0 },
	{ "elements_25_exact_full", 27, "Device.X", 1, 0, 0, 0 },
	{ "elements_1_empty_string", 3, "", 1, 0, 0, 0 },
	{ "elements_1_long_3000", 3, A1000 A1000 A1000, 1, 0, 0, 0 },
	{ "elements_25_long", 27, A100, 1, 0, 1, 0 },
	{ "open_fails_1", 3, "Device.X", 0, 0, 0, 0 },
	{ "open_fails_30", 32, "Device.X", 0, 0, 0, 0 },
	{ "open_fails_26", 28, "Device.X", 0, 0, 0, 0 },
	{ "open_fails_25", 27, "Device.X", 0, 0, 0, 0 },
	{ "crash_elements_26", 28, "Device.X", 1, 0, 0, 1 },
	{ "crash_elements_27", 29, "Device.X", 1, 0, 0, 1 },
	{ "crash_elements_30", 32, "Device.X", 1, 0, 0, 1 },
	{ "crash_elements_50", 52, "Device.X", 1, 0, 0, 1 },
	{ "crash_elements_75", 77, "Device.X", 1, 0, 0, 1 },
	{ "crash_elements_1000", 1002, "Device.X", 1, 0, 0, 1 },
	{ NULL }
};
