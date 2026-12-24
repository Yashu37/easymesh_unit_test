/*
 * TEST CASES / CONSTRUCTOR: construct_check_router (fixed copy: crash_ row renamed reject_; the missing-symbol row now passes)
 *
 * check_router(con) (reader thread liveness check, compiled only with WITH_SPAKE2): renders con->remote_endpoint with rtSocketStorage_ToString into remote_addr[128], opens
 * /usr/lib/libsecure_wrapper.so, looks up v_secure_system and runs "ping -c 1 <remote_addr> > /dev/null"; if the ping fails it calls rtConnection_ConnectAndRegister(con, &con->reader_reconnect_time);
 * then dlclose.
 * Rows: {name, kind, nullcon, lib, sym, ping_rc}: remote 127.0.0.1 / 10.1.2.3 / unix path / unix path with shell metacharacters / IPv6 / 99 char unix path / family unset; ping succeeding or failing;
 * NULL connection; the secure wrapper library missing; the symbol missing.
 * The dynamic loader calls and v_secure_system are stand-ins that record what they were given (the real library is not installed); the runner checks the dlopen path, the exact command line, whether and
 * with which arguments the reconnect was requested, and the dlclose count, against an independent model.
 * Expected (CORRECT behaviour): a ping is only run for a host address (IPv4 / IPv6); a failed ping reconnects exactly once with &con->reader_reconnect_time; a loaded library is always released
 * (dlclose) also when the symbol is missing; a missing library does not terminate the router; nothing from the endpoint reaches the shell unquoted; NULL connection does nothing.
 * IMPORTANT: none - remote_addr[128] is filled with sizeof (bounded); the "remote_addr != NULL" test is always true for an array.
 * crash_* rows abort the original (run last, unforked): the library missing makes the function call exit(1) - the whole router process ends.
 * spec_* rows are wrong behaviour that does not abort: (1) the endpoint is pinged even for AF_UNIX ("unix:///tmp/rtrouted" is not a host, ping always fails, so every check forces a reconnect);
 * (2) a unix path containing shell metacharacters is placed unquoted in the ping command line run through v_secure_system (command injection); (3) an AF_INET6 endpoint gives an empty address
 * (rtSocketStorage_ToString has no IPv6 branch) so "ping -c 1 " is run; (4) a missing v_secure_system symbol returns without dlclose (library handle leaked).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, kind, nullcon, lib, sym, ping_rc} */
ck_case_t ck_suite[] = {
 {"ok_ping_ok_no_reconnect_127",                1, 0, 1, 1, 0},
 {"ok_ping_fails_reconnects_127",               1, 0, 1, 1, 1},
 {"ok_ping_fails_with_negative_rc_reconnects",  1, 0, 1, 1, -1},
 {"ok_ping_ok_other_address",                   2, 0, 1, 1, 0},
 {"ok_ping_fails_other_address_reconnects",     2, 0, 1, 1, 256},
 {"ok_null_connection_does_nothing",            1, 1, 1, 1, 0},
 {"ok_null_connection_library_missing_does_nothing", 1, 1, 0, 1, 0},
 /* wrong behaviour that does not abort (stay failing) */
 {"spec_unix_endpoint_is_not_pinged",           3, 0, 1, 1, 0},
 {"spec_unix_endpoint_does_not_force_reconnect", 3, 0, 1, 1, 1},
 {"spec_unix_99_char_path_is_not_pinged",       6, 0, 1, 1, 0},
 {"spec_unix_path_shell_metacharacters_unquoted", 4, 0, 1, 1, 0},
 {"spec_inet6_endpoint_pings_empty_address",    5, 0, 1, 1, 0},
 {"spec_unset_family_is_not_pinged",            7, 0, 1, 1, 0},
 {"spec_missing_symbol_leaks_library_handle",   1, 0, 1, 0, 0},
 /* the original ends the process here (crash_library_missing_exits_process); the fixed copy returns */
 {"reject_library_missing_does_not_exit_process", 1, 0, 0, 1, 0},
 {NULL, 0, 0, 0, 0, 0}
};
