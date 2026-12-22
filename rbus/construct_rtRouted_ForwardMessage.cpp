/*
 * TEST CASES / CONSTRUCTOR: construct_rtRouted_ForwardMessage
 *
 * rtRouted_ForwardMessage(sender, hdr, buff, n, subscription): rebuilds the received header (sequence number, flags, topic and reply topic copied with rtString_Copy into 256 byte arrays, T1..T5, control_data =
 * subscription->id, payload_length = hdr->payload_length), encodes it into subscription->client->send_buffer (8192 bytes) and sends header + n payload bytes to subscription->client->fd with one sendmsg
 * (MSG_NOSIGNAL). EBADF -> rtErrorFromErrno(EBADF); any other send error -> warning + RT_FAIL.
 * Each row is built by the runner as exact-size heap objects (hdr, subscription, client, send_buffer, payload) with ROD_GUARD poison behind them; the other end of a socketpair is read and decoded and compared
 * with the values passed (header fields, topics, T1..T5, payload bytes, no extra bytes).
 * Rows: payload lengths 0, 1, 100, 4000, 8000; topics empty / 255 chars / 256 non-NUL bytes (copy truncated to 255, no overrun); flag combinations; subscription ids 0 and 0xFFFFFFFF; a NULL sender (unused unless
 * the traffic monitor is on); the traffic monitor on (stand-in called once); two forwards in a row; a closed fd and fd -1 (EBADF), a closed peer (RT_FAIL + client info call), a full non-blocking socket (RT_FAIL);
 * then (spec) hdr->payload_length different from n, a partial sendmsg on a non-blocking socket, and last the crash_* rows.
 * (fixed copy: the crash_ rows are renamed reject_ - NULL arguments return RT_ERROR, an unterminated reply topic is cut at 255 characters)
 * Expected (CORRECT behaviour, independent oracle in the runner): header fields as passed and control_data = subscription id; a header that announces payload_length bytes is followed by exactly that many bytes;
 * a short sendmsg is an error; invalid arguments return an error without sending anything.
 * IMPORTANT: crash_reply_topic_array_not_terminated is a string over-read (hdr->reply_topic is a char[256] without a NUL; in the row the padding and T1..T5 behind it hold non-zero bytes like an uninitialised header, so rtString_Copy runs on to the end of the object).
 * crash_* rows abort the original (run last, unforked): NULL hdr / subscription / subscription->client / client->send_buffer. (A NULL buff with n > 0 and a negative n are rejected by sendmsg with an error and nothing is sent: ok_ rows.)
 * spec_* rows are wrong behaviour that does not abort: (1) hdr->payload_length is copied into the header while n bytes are sent (the framing announces a different length from what is on the wire);
 * (2) the result of sendmsg is only compared with -1, so a partial send is reported as RT_OK with a torn message on the stream.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define RB 0x10u
#define REQ 0x01u
/* {name, scn, topick, rtopick, n, plen(-1 = n), flags, sub} */
fm_case_t fm_suite[] = {
 {"ok_forward_basic",                       1, 0, 0, 100,  -1, RB,       7u},
 {"ok_forward_empty_payload",               1, 0, 0, 0,    -1, RB,       7u},
 {"ok_forward_one_byte",                    1, 0, 0, 1,    -1, 0,        1u},
 {"ok_forward_4000_bytes",                  1, 0, 0, 4000, -1, RB,       9u},
 {"ok_forward_8000_bytes",                  1, 0, 0, 8000, -1, RB,       9u},
 {"ok_forward_empty_topics",                1, 1, 1, 10,   -1, 0,        3u},
 {"ok_forward_empty_topic_only",            1, 1, 0, 10,   -1, 0,        3u},
 {"ok_forward_empty_reply_only",            1, 0, 1, 10,   -1, 0,        3u},
 {"ok_forward_255_char_topic",              1, 2, 0, 20,   -1, RB,       3u},
 {"ok_forward_255_char_reply_topic",        1, 0, 2, 20,   -1, RB,       3u},
 {"ok_forward_255_char_both_topics",        1, 2, 2, 20,   -1, RB,       3u},
 {"ok_forward_topic_not_terminated_is_cut_at_255", 1, 3, 0, 20, -1, RB,  3u},
 {"ok_forward_request_flag",                1, 0, 0, 16,   -1, REQ,      12u},
 {"ok_forward_all_flag_bits",               1, 0, 0, 16,   -1, 0xFFFFFFFFu, 12u},
 {"ok_forward_subscription_id_zero",        1, 0, 0, 16,   -1, RB,       0u},
 {"ok_forward_subscription_id_max",         1, 0, 0, 16,   -1, RB,       0xFFFFFFFFu},
 {"ok_forward_null_sender",                 7, 0, 0, 32,   -1, RB,       5u},
 {"ok_forward_traffic_monitor_enabled",     14, 0, 0, 32,  -1, RB,       5u},
 {"ok_forward_two_in_a_row",                15, 0, 0, 64,  -1, RB,       5u},
 {"ok_closed_fd_returns_ebadf",             8, 0, 0, 16,   -1, RB,       5u},
 {"ok_fd_minus_one_returns_ebadf",          13, 0, 0, 16,  -1, RB,       5u},
 {"ok_peer_closed_returns_fail",            9, 0, 0, 16,   -1, RB,       5u},
 {"ok_nonblocking_full_buffer_fails",       10, 0, 0, 100, -1, RB,       5u},
 {"ok_null_buffer_with_length_fails",       6, 0, 0, 16,   -1, RB,       5u},
 {"ok_negative_length_fails",               16, 0, 0, -1,  0,  RB,       5u},
 /* wrong behaviour that does not abort (stay failing) */
 {"spec_payload_length_larger_than_n",      1, 0, 0, 20,   40, RB,       5u},
 {"spec_payload_length_smaller_than_n",     1, 0, 0, 40,   20, RB,       5u},
 {"spec_payload_length_zero_with_data",     1, 0, 0, 10,   0,  RB,       5u},
 {"spec_partial_send_reported_as_ok",       11, 0, 0, 60000, -1, RB,     5u},
 {"spec_partial_send_reported_as_ok_20k",   11, 0, 0, 20000, -1, RB,     5u},
 /* abort the original (run last, unforked) */
 {"reject_reply_topic_array_not_terminated", 12, 0, 3, 20,  -1, RB,       5u},
 {"reject_null_subscription",                2, 0, 0, 16,   -1, RB,       5u},
 {"reject_null_subscription_client",         3, 0, 0, 16,   -1, RB,       5u},
 {"reject_null_send_buffer",                 4, 0, 0, 16,   -1, RB,       5u},
 {"reject_null_header",                      5, 0, 0, 16,   -1, RB,       5u},
 {NULL, 0, 0, 0, 0, 0, 0, 0}
};
