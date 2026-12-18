/*
 * TEST CASES / CONSTRUCTOR: construct_rbus_open
 *
 * rbus_open(handle, componentName): a NULL handle or componentName is INVALID_INPUT. A handle that already exists with the same name is closed first (previous registrations are
 * cancelled). A full handle list (16) is OUT_OF_RESOURCES. The broker connection is opened when there is none, the component object is registered, the timeouts are
 * initialised, a new handle (componentName copy, id = previous id + 1, connection, empty subscription / callback vectors) is added to the list and returned, and a marker file
 * /tmp/.rbus/<pid>_<id> is created. Any failure after those steps unwinds in reverse order (unregister the object, then - when the list is empty - the disconnect handler and the
 * broker connection, then the process pre-initialisation) and returns BUS_ERROR (OUT_OF_RESOURCES for the full list); *handle is not written.
 * Inputs crossed: first open / further opens / 15 and 16 handles already open, re-open of an existing name with and without other handles, broker connection already open or
 * not, failing broker / register / timeout steps, names of 0 .. 1000 characters, NULL handle / componentName / both.
 * Expected (CORRECT behaviour): the return code, the ordered calls (close, pre-init, broker, register, timeouts, add, unwind) and the handle list of the reference in the runner.
 * No array overflow / underflow: filename[256] is written by snprintf with size 255. Rows named crash_* abort the original: a re-open of an existing name whose later step
 * fails (broker connection cannot be re-opened, or the list is still full) frees the already closed old handle a second time. They run LAST and UNFORKED.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, cn, namepad, reopen, others, conn, broker_rc, reg_rc, tmo_rc, nulls}; componentName = cn + namepad 'n' */
ropen_case_t ropen_suite[] = {
 {"ok_first_open",                         "compA", 0, 0, 0, 0, 0, 0, 0, 0},
 {"ok_second_open_connection_exists",      "compA", 0, 0, 1, 1, 0, 0, 0, 0},
 {"ok_open_with_15_open_makes_16",         "compA", 0, 0, 15, 1, 0, 0, 0, 0},
 {"ok_open_with_16_open_is_full",          "compA", 0, 0, 16, 1, 0, 0, 0, 0},
 {"ok_reopen_same_name_only_handle",       "compA", 0, 1, 0, 1, 0, 0, 0, 0},
 {"ok_reopen_same_name_with_others",       "compA", 0, 1, 2, 1, 0, 0, 0, 0},
 {"ok_reopen_register_fails",              "compA", 0, 1, 0, 1, 0, 3, 0, 0},
 {"ok_reopen_timeouts_fail",               "compA", 0, 1, 2, 1, 0, 0, 5, 0},
 {"ok_broker_open_fails_first",            "compA", 0, 0, 0, 0, 7, 0, 0, 0},
 {"ok_register_fails_only_handle_unwinds_broker", "compA", 0, 0, 0, 0, 0, 3, 0, 0},
 {"ok_register_fails_with_others_keeps_broker",  "compA", 0, 0, 2, 1, 0, 3, 0, 0},
 {"ok_timeouts_fail_only_handle_unwinds_broker", "compA", 0, 0, 0, 0, 0, 0, 5, 0},
 {"ok_timeouts_fail_with_others",          "compA", 0, 0, 2, 1, 0, 0, 5, 0},
 {"ok_name_empty",                         "", 0, 0, 0, 0, 0, 0, 0, 0},
 {"ok_name_len_300",                       "c", 299, 0, 0, 0, 0, 0, 0, 0},
 {"ok_name_len_1000",                      "c", 999, 0, 1, 1, 0, 0, 0, 0},
 {"ok_null_handle",                        "compA", 0, 0, 0, 0, 0, 0, 0, 1},
 {"ok_null_component_name",                "compA", 0, 0, 0, 0, 0, 0, 0, 2},
 {"ok_null_handle_and_name",               "compA", 0, 0, 0, 0, 0, 0, 0, 3},
 /* ---- abort the original (run last, unforked) ---- */
 {"crash_reopen_broker_reopen_fails",      "compA", 0, 1, 0, 1, 7, 0, 0, 0},
 {"crash_reopen_list_still_full",          "compA", 0, 1, 16, 1, 0, 0, 0, 0},
 {NULL, "", 0, 0, 0, 0, 0, 0, 0, 0}
};
