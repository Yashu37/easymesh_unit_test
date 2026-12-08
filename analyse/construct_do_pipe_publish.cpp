/*
 * TEST CASES / CONSTRUCTOR: construct_do_pipe_publish
 *
 * Inputs crossed: csi NULL; csi_fd negative (open succeeds / fails) or positive (open not called) or 0; csi_sess_number 0 / typical / INT_MAX / negative / INT_MIN (longest path);
 * write succeeds / fails / writes fewer bytes; len 0 / small / the 256-byte maximum of the buffer.
 * Expected (CORRECT behaviour, independent model in the runner): NULL csi -> RETURN_ERR; csi_fd < 0 -> open("/tmp/csi_motion_pipe<N>") once, failure -> RETURN_ERR with csi_fd still negative,
 * success stores the descriptor; then every valid descriptor (>= 0) gets exactly one write(fd, buffer, len) and a failing write -> RETURN_ERR; otherwise RETURN_OK;
 * nothing is written outside fifo_path[64] and nothing past len bytes of the buffer is read.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "mdp.h"

char mdp_slot[MDP_SLOT_SZ + MDP_PAD];
char mdp_buf[MDP_BUF + MDP_PAD];
alignas(16) char mdp_csi_buf[sizeof(csi_session_t) + MDP_PAD];
int  mdp_opens, mdp_writes, mdp_open_ret, mdp_write_ret, mdp_wfd, mdp_wlen;
char mdp_open_path[128];

/* name, csi_null, fd, sess, open_ret, write_ret, len, null_buf */
mdp_case_t mdp_suite[] = {
    { "csi_null",                 1, -1, 1,  7, 10, 10, 0 },
    { "open_ok_write_ok",         0, -1, 1,  7, 10, 10, 0 },
    { "open_fails",               0, -1, 1, -1, 10, 10, 0 },
    { "open_ok_write_fails",      0, -1, 1,  7, -1, 10, 0 },
    { "fd_positive_write_ok",     0,  5, 1,  7, 10, 10, 0 },
    { "fd_positive_write_fails",  0,  5, 1,  7, -1, 10, 0 },
    { "fd_positive_no_open",      0,  9, 3,  7, 10, 10, 0 },
    { "sess_zero",                0, -1, 0,  7, 10, 10, 0 },
    { "sess_large",               0, -1, 123456, 7, 10, 10, 0 },
    { "sess_int_max",             0, -1, INT_MAX, 7, 10, 10, 0 },
    { "sess_negative",            0, -1, -5, 7, 10, 10, 0 },
    { "sess_int_min",             0, -1, INT_MIN, 7, 10, 10, 0 },
    { "len_zero",                 0, -1, 1,  7, 0, 0, 0 },
    { "len_zero_null_buffer",     0, -1, 1,  7, 0, 0, 1 },
    { "len_one",                  0, -1, 1,  7, 1, 1, 0 },
    { "len_max_256",              0, -1, 1,  7, 256, 256, 0 },
    { "short_write",              0, -1, 1,  7, 4, 10, 0 },
    { "fd_zero_open_returns_zero",0, -1, 1,  0, 10, 10, 0 },
    { "fd_zero_on_entry",         0,  0, 1,  7, 10, 10, 0 },
    { "open_returns_1",           0, -1, 1,  1, 10, 10, 0 },
    { "fail_then_sess_int_min",   0, -1, INT_MIN, -1, 10, 10, 0 },
    { NULL, 0, 0, 0, 0, 0, 0, 0 }
};

void construct_do_pipe_publish_input(const mdp_case_t *tc)
{
    memset(mdp_slot, 'Z', sizeof(mdp_slot)); memset(mdp_buf, 'Q', sizeof(mdp_buf));
    memset(mdp_csi_buf, 0, sizeof(mdp_csi_buf));
    csi_session_t *c = (csi_session_t *)mdp_csi_buf;
    c->csi_fd = tc->fd; c->csi_sess_number = tc->sess;
    mdp_opens = mdp_writes = mdp_wfd = mdp_wlen = 0; mdp_open_path[0] = 0;
    mdp_open_ret = tc->open_ret; mdp_write_ret = tc->write_ret;
}
