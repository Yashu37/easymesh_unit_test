/*
 * TEST CASES / CONSTRUCTOR: construct_rtConnection_ReadAndDropBytes
 *
 * _rtConnection_ReadAndDropBytes(fd, bytes_to_read): reads and discards bytes_to_read bytes from the socket fd, at most 512 per recv into the local buff[512]. 0 bytes returns RT_OK without
 * reading; a closed peer (recv 0) returns ENOTCONN; a recv error returns that errno as rtError (EINTR is retried). Before every recv it does FD_ZERO / FD_SET(fd, &read_fds) on a local
 * fd_set that is never used afterwards.
 * Each row (rd_case_t: scenario, fd mode, N, A): a socketpair whose peer wrote A bytes, bytes_to_read N in {0, 1, 511, 512, 513, 1024, 100000, UINT_MAX}, A below / equal / above N; blocking with the
 * peer's write side shut down, non-blocking with the peer open, a signal interrupting the first recv; the fd itself, a closed fd, -1, -100, and the socket dup'd to fd 1023, 1024 and 1100.
 * (fixed copy: the crash_ rows are renamed reject_ - the unused fd_set is gone, fd 1024 / 1100 work and fd -100 gets EBADF)
 * Expected (CORRECT behaviour): exactly min(N, A) bytes are consumed and the rest stay in the socket in order; RT_OK when A >= N, ENOTCONN when A < N and the peer is closed, EAGAIN when
 * A < N and the socket is non-blocking and open, EBADF for an invalid fd; N == 0 never touches the fd; any valid descriptor number works, whatever its value.
 * IMPORTANT (stack array overflow / underflow): fd_set read_fds is 128 bytes (FD_SETSIZE 1024 bits): FD_SET(fd, ...) with fd >= 1024 writes past the end of the stack array and with fd <= -65 writes
 * before it, although read_fds is never used. Rows named crash_* abort the original: they run LAST and UNFORKED.
 * No poison objects: the function has no pointer arguments, so the runner has nothing to hand it; buff[512] and read_fds are covered by ASan's stack redzones (see the runner header for the checks).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "common.h"

/* {name, scn, fdmode, N, A} */
rd_case_t rd_suite[] = {
 {"ok_zero_bytes_nothing_consumed",              1, 0, 0,      10},
 {"ok_zero_bytes_invalid_fd",                    1, 3, 0,      10},
 {"ok_zero_bytes_fd_minus_100",                  1, 4, 0,      10},
 {"ok_zero_bytes_fd_1100",                       1, 6, 0,      10},
 {"ok_one_byte",                                 1, 0, 1,      10},
 {"ok_exact_available",                          1, 0, 10,     10},
 {"ok_less_than_available_rest_kept",            1, 0, 10,     100},
 {"ok_511_bytes",                                1, 0, 511,    2000},
 {"ok_512_bytes",                                1, 0, 512,    2000},
 {"ok_513_bytes",                                1, 0, 513,    2000},
 {"ok_1024_bytes",                               1, 0, 1024,   2000},
 {"ok_100000_bytes",                             1, 0, 100000, 150000},
 {"ok_100000_bytes_exact",                       1, 0, 100000, 100000},
 {"ok_peer_closed_before_enough_1",              1, 0, 5,      4},
 {"ok_peer_closed_before_enough_513",            1, 0, 513,    512},
 {"ok_peer_closed_nothing_written",              1, 0, 100,    0},
 {"ok_peer_closed_uint_max",                     1, 0, UINT_MAX, 1000},
 {"ok_nonblocking_not_enough_data",              2, 0, 100,    10},
 {"ok_nonblocking_enough_data",                  2, 0, 10,     100},
 {"ok_nonblocking_no_data",                      2, 0, 1,      0},
 {"ok_closed_fd_ebadf",                          1, 1, 10,     10},
 {"ok_fd_minus_1_ebadf",                         1, 3, 10,     10},
 {"ok_fd_1023_last_valid_fd_set_bit",            1, 2, 600,    1000},
 {"ok_eintr_then_data",                          3, 0, 1000,   1000},
 {"ok_eintr_then_more_than_chunk",               3, 0, 1500,   1500},
 /* abort the original (run last, unforked) */
 {"reject_fd_1024",                               1, 5, 10,     100},
 {"reject_fd_1100",                               1, 6, 10,     100},
 {"reject_fd_minus_100",                          1, 4, 10,     10},
 {NULL, 0, 0, 0, 0}
};
