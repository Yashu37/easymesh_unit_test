/*
 * TEST CASES / CONSTRUCTOR: construct_rtRouted_RegisterNewClient
 *
 * rtRouted_RegisterNewClient(fd, remote_endpoint): allocates an rtConnectedClient, initialises it (fd, state ReadHeaderPreamble, bytes_to_read 6, two 8192 byte zeroed buffers, copy of the whole
 * 128 byte sockaddr_storage, empty header), formats the peer into remote_address[108] with rtSocketStorage_ToString ("a.b.c.d" and the port for AF_INET, "unix://<sun_path>" and port 0 for AF_UNIX),
 * builds ident[128] = "<address>:<port>/<fd>" with snprintf and appends the client to gClients.
 * Rows: AF_INET 127.0.0.1 / 255.255.255.255 / 0.0.0.0 / 10.20.30.40 with ports 0, 80, 10001, 65535; AF_UNIX paths of 0, 1, 99, 100, 107 characters and an unterminated 108 byte sun_path and a storage that
 * is non-zero all the way (the address is cut at 107 characters and ident never overflows); fd 0, 5, 1023, INT_MAX and -1; several registrations in a row; AF_UNSPEC.
 * Each row passes the endpoint as an exact-size runner object with ROD_GUARD poison behind it; the runner reads the client back from gClients and compares every field with an independent model.
 * (fixed copy: the crash_ row is renamed reject_ - a NULL endpoint registers nothing)
 * Expected (CORRECT behaviour): ident = "<peer address>:<port>/<fd>" where the address identifies the peer; clients are appended in order; a NULL endpoint is rejected without registering anything.
 * IMPORTANT: none found - remote_address[108] and ident[128] are written only through bounded calls (ToString with 108, snprintf with 128; the longest ident is 107 + ":65535/2147483647").
 * crash_* rows abort the original (run last, unforked): a NULL remote_endpoint is passed to memcpy.
 * spec_* rows are wrong behaviour that does not abort: an AF_INET6 peer gets an empty address (rtSocketStorage_ToString has no AF_INET6 branch), so ident is ":0/<fd>" and the peer can not be told
 * from any other IPv6 client.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "common.h"

/* {name, fam, plen, ip, port, fd, count} */
rn_case_t rn_suite[] = {
 {"ok_inet_loopback",                    1, 0, 0, 10001, 5,        1},
 {"ok_inet_broadcast_address",           1, 0, 1, 65535, 6,        1},
 {"ok_inet_any_address",                 1, 0, 2, 0,     7,        1},
 {"ok_inet_other_address_port_80",       1, 0, 3, 80,    8,        1},
 {"ok_inet_fd_zero",                     1, 0, 0, 10001, 0,        1},
 {"ok_inet_fd_1023",                     1, 0, 0, 10001, 1023,     1},
 {"ok_inet_fd_int_max",                  1, 0, 1, 65535, INT_MAX,  1},
 {"ok_inet_fd_minus_one",                1, 0, 0, 10001, -1,       1},
 {"ok_inet_other_storage_bytes_non_zero", 6, 0, 3, 4242, 9,        1},
 {"ok_unix_typical_path",                2, 12, 0, 0,    9,        1},
 {"ok_unix_empty_path",                  2, 0,  0, 0,    10,       1},
 {"ok_unix_one_char_path",               2, 1,  0, 0,    11,       1},
 {"ok_unix_99_char_path",                2, 99, 0, 0,    12,       1},
 {"ok_unix_100_char_path",               2, 100, 0, 0,   13,       1},
 {"ok_unix_101_char_path_cut",           2, 101, 0, 0,   14,       1},
 {"ok_unix_107_char_path_cut",           2, 107, 0, 0,   INT_MAX,  1},
 {"ok_unix_108_char_unterminated_path_cut", 2, -1, 0, 0, INT_MAX,  1},
 {"ok_unix_storage_all_non_zero_cut",    2, -2, 0, 0,    INT_MAX,  1},
 {"ok_unspec_family_empty_address",      4, 0, 0, 0,     15,       1},
 {"ok_three_registrations_in_order",     1, 0, 3, 7000,  20,       3},
 {"ok_many_registrations",               2, 20, 0, 0,    30,       50},
 /* wrong behaviour that does not abort (stay failing) */
 {"spec_inet6_peer_has_empty_address",   3, 0, 0, 9000,  16,       1},
 /* abort the original (run last, unforked) */
 {"reject_null_remote_endpoint",          5, 0, 0, 0,     17,       1},
 {NULL, 0, 0, 0, 0, 0, 0}
};
