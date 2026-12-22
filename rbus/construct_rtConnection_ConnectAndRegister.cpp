/*
 * TEST CASES / CONSTRUCTOR: construct_rtConnection_ConnectAndRegister
 *
 * rtConnection_ConnectAndRegister(con, reconnect_time): first connection (con->fd == -1): creates the socket, connects to con->remote_endpoint (retrying max_retries times, 1 s apart), stores the local
 * endpoint and returns. Reconnect (con->fd != -1): only the first thread whose reconnect_time is newer than con->reconnect_time reconnects (closes the old fd, new socket, connect) and then re-sends one
 * "add" subscribe message per in-use listener; other callers wait for it or return RT_OK ("previously complete"). Local arrays: remote_addr[128], local_addr[128] (ToString with sizeof), tbuff1..3[100]
 * (rtTime_ToString).
 * Each row is {name, kind, first, rt, inprog, nlisten, nullexpr, retries, scn}: remote = unix listener / 127.0.0.1 listener / nothing listening (unix, inet) / unset family / unix 99 char path / listener gone;
 * first connection or reconnect; reconnect_time newer / older / NULL / equal; another thread reconnecting; number of in-use listeners (1, 5, 128); an in-use listener without expression; max_retries;
 * NULL connection; socket() failing (EMFILE).
 * The runner builds the con as an exact-size heap object with ROD_GUARD poison behind it, opens real listening sockets, accepts what arrives, and checks fd state, peer, local endpoint, EOF on the old
 * connection, the subscribe messages (topic, add, expression, route id, order) and reconnect_in_progress against an independent model.
 * (fixed copy: the crash_ rows are renamed reject_ - an unusable family returns EAFNOSUPPORT, an in-use listener without expression is skipped)
 * Expected (CORRECT behaviour): the result says whether a connection exists (RT_NO_CONNECTION when none could be made, also with max_retries 0); an unusable endpoint family or an in-use listener without
 * expression must not abort the process; a failed reconnect (socket() failing included) clears reconnect_in_progress so that waiting threads are released.
 * IMPORTANT: none found - remote_addr / local_addr are filled by ToString with sizeof (bounded) and tbuff1..3 by rtTime_ToString ("hh:mm:ss.uuuuuu", 15 chars) from valid times.
 * crash_* rows abort the original (run last, unforked): remote_endpoint family never set (rtSocketStorage_GetLength abort()), an in-use listener with a NULL expression (strdup(NULL)).
 * spec_* rows are wrong behaviour that does not abort: (1) max_retries == 0 leaves ret at 0, so RT_OK is returned with an unconnected socket; (2) when socket() fails during a reconnect the function returns
 * without clearing reconnect_in_progress, so every other thread waiting in the usleep loop waits forever.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, kind, first, rt, inprog, nlisten, nullexpr, retries, scn} */
cr_case_t cr_suite[] = {
 {"ok_first_connect_unix",                        1, 1, 0, 0, 0,   -1, 3, 0},
 {"ok_first_connect_inet",                        2, 1, 0, 0, 0,   -1, 3, 0},
 {"ok_first_connect_unix_99_char_path",           6, 1, 0, 0, 0,   -1, 3, 0},
 {"ok_first_connect_with_listeners_sends_nothing", 1, 1, 0, 0, 5,   -1, 3, 0},
 {"ok_first_connect_unlimited_retries_listener_up", 1, 1, 0, 0, 0, -1, -1, 0},
 {"ok_null_connection",                           1, 1, 0, 0, 0,   -1, 3, 1},
 {"ok_first_connect_no_listener_unix",            3, 1, 0, 0, 0,   -1, 1, 0},
 {"ok_first_connect_no_listener_inet",            4, 1, 0, 0, 0,   -1, 1, 0},
 {"ok_reconnect_newer_time_unix",                 1, 0, 0, 0, 0,   -1, 3, 0},
 {"ok_reconnect_newer_time_inet",                 2, 0, 0, 0, 0,   -1, 3, 0},
 {"ok_reconnect_restores_one_listener",           1, 0, 0, 0, 1,   -1, 3, 0},
 {"ok_reconnect_restores_five_listeners",         1, 0, 0, 0, 5,   -1, 3, 0},
 {"ok_reconnect_restores_all_128_listeners",      2, 0, 0, 0, 128, -1, 3, 0},
 {"ok_reconnect_null_time_counts_as_now",         1, 0, 2, 0, 2,   -1, 3, 0},
 {"ok_reconnect_older_time_already_done",         1, 0, 1, 0, 3,   -1, 3, 0},
 {"ok_reconnect_equal_time_already_done",         1, 0, 3, 0, 3,   -1, 3, 0},
 {"ok_reconnect_waits_for_other_thread",          1, 0, 0, 1, 2,   -1, 3, 0},
 {"ok_reconnect_server_gone_no_connection",       7, 0, 0, 0, 2,   -1, 1, 0},
 /* wrong behaviour that does not abort (stay failing) */
 {"spec_zero_retries_reports_success_unconnected", 3, 1, 0, 0, 0,  -1, 0, 0},
 {"spec_reconnect_socket_failure_leaves_in_progress_set", 1, 0, 0, 0, 0, -1, 3, 2},
 /* abort the original (run last, unforked) */
 {"reject_remote_endpoint_family_unset_first",     5, 1, 0, 0, 0,   -1, 3, 0},
 {"reject_remote_endpoint_family_unset_reconnect", 5, 0, 0, 0, 0,   -1, 3, 0},
 {"reject_in_use_listener_without_expression",     1, 0, 0, 0, 3,   1,  3, 0},
 {NULL, 0, 0, 0, 0, 0, 0, 0, 0}
};
