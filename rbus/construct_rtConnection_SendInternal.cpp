/*
 * TEST CASES / CONSTRUCTOR: construct_rtConnection_SendInternal
 *
 * rtConnection_SendInternal(con, buff, n, topic, reply_topic, flags, seq, T1, T2, T3): NULL con returns EINVAL. Otherwise it builds an rtMessageHeader (topic and reply_topic copied with
 * rtString_Copy into the 256 byte header fields, NULL reply_topic -> empty, sequence number, flags, payload length n), encodes it into con->send_buffer, and sends header + payload with ONE
 * sendmsg on con->fd (struct iovec send_vec[2]); a short or failed send is retried up to 4 times; ENOTCONN / EPIPE return RT_NO_CONNECTION at once; send_buffer_in_use is 1 while the
 * buffer is used and 0 on every return after the header was built.
 * Each row is one scenario (scn, see the runner) on one end of a real AF_UNIX socketpair: a normal send, NULL topic / reply, topic and reply of 255 / 256 / 300 characters and empty,
 * payloads of 0, 1, 10, 8192 and 60000 bytes, flags and sequence number extremes, NULL con, a closed peer (EPIPE), fd -1 (EBADF), send_buffer_in_use already set, two sends in a row, and a
 * non-blocking socket with a 2 KB send buffer that takes only part of a 60000 byte message.
 * Expected (CORRECT behaviour): the peer reads exactly one message: header (marker, version, length, seq, flags, payload length, topic, reply topic) followed by the n payload bytes,
 * byte for byte, in order; an error is returned without leaving a partial message on the wire; send_buffer_in_use is 0 afterwards; a topic / reply that does not fit 255 characters is
 * not silently cut (either rejected, or delivered whole).
 * No array overflow in send_vec[2] (two initialisers) or in the header: the send buffer is allocated at the exact encoded size (header_length) and ROD_GUARD poisoned behind it.
 * IMPORTANT: none. spec_* rows are wrong behaviour that does not abort: a topic / reply_topic of 256 or more characters is silently cut to 255 (the message is routed to another topic),
 * and a partial sendmsg is retried from the start / abandoned after the first part of the message was already written (a torn message stays on the stream while an error is returned).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, scn, topic, reply, payload, flags, seq} */
si_case_t si_suite[] = {
 {"ok_normal_send",                         1, 0, 0, 10,    0,    7},
 {"ok_topic_only_reply_null",               1, 0, 1, 10,    0,    7},
 {"ok_topic_null_reply_null",               1, 1, 1, 10,    0,    7},
 {"ok_topic_null_reply_set",                1, 1, 0, 10,    0,    7},
 {"ok_topic_empty_reply_empty",             1, 5, 5, 10,    0,    7},
 {"ok_topic_255",                           1, 2, 1, 10,    0,    7},
 {"ok_reply_255",                           1, 0, 2, 10,    0,    7},
 {"ok_topic_255_reply_255",                 1, 2, 2, 10,    0,    7},
 {"ok_payload_empty",                       1, 0, 0, 0,     0,    7},
 {"ok_payload_1_byte",                      1, 0, 0, 1,     0,    7},
 {"ok_payload_8192",                        1, 0, 0, 8192,  0,    7},
 {"ok_payload_60000",                       1, 0, 0, 60000, 0,    7},
 {"ok_flags_request",                       1, 0, 0, 10,    0x01, 7},
 {"ok_flags_response",                      1, 0, 0, 10,    0x02, 7},
 {"ok_flags_all_defined",                   1, 0, 0, 10,    0x3F, 7},
 {"ok_flags_high_bits",                     1, 0, 0, 10,    0xF0000000u, 7},
 {"ok_sequence_0",                          1, 0, 0, 10,    0,    0},
 {"ok_sequence_max",                        1, 0, 0, 10,    0,    0xFFFFFFFFu},
 {"ok_roundtrip_args_ignored",              9, 0, 0, 10,    0x02, 7},
 {"ok_null_connection",                     2, 0, 0, 10,    0,    7},
 {"ok_peer_closed_returns_no_connection",   3, 0, 0, 10,    0,    7},
 {"ok_fd_minus_1",                          4, 0, 0, 10,    0,    7},
 {"ok_send_buffer_already_in_use",          5, 0, 0, 10,    0,    7},
 {"ok_two_sends_in_a_row",                  6, 0, 0, 10,    0,    7},
 {"ok_two_sends_large_payload",             6, 0, 0, 8192,  0,    7},
 /* wrong behaviour that does not abort (stay failing) */
 {"spec_topic_256_cut",                     1, 3, 1, 10,    0,    7},
 {"spec_topic_300_cut",                     1, 4, 1, 10,    0,    7},
 {"spec_reply_300_cut",                     1, 0, 4, 10,    0,    7},
 {"spec_partial_send_leaves_torn_message",  7, 0, 0, 60000, 0,    7},
 {NULL, 0, 0, 0, 0, 0, 0}
};
