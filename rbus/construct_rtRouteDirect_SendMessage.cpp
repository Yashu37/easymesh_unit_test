/*
 * TEST CASES / CONSTRUCTOR: construct_rtRouteDirect_SendMessage
 *
 * rtRouteDirect_SendMessage(pClient, pInBuff, inLength, subscriptionId, rawData): NULL client / NULL buffer / length <= 0 return RT_ERROR. Otherwise it builds a header (sequence 1, flag RawBinary,
 * control_data = subscriptionId when rawData else clientID, topic = pClient->clientTopic copied with rtString_Copy into the 256 byte header topic, no reply topic, payload length = inLength),
 * encodes it into the static buffer[8192] and sends header + payload with ONE sendmsg on pClient->clientFD (struct iovec send_vec[2]); EBADF returns that error, any other failure RT_FAIL.
 * Each row (rs_case_t: scenario, topic kind, length, rawData, subscriptionId, clientID): payload lengths 1, 100, 8192, 8193, 60000, 0, -1, -100; topics "Device.Topic", empty, 255 characters,
 * "t" and a 256 byte array without a NUL; rawData both ways with subscription ids 0, 1 and 0xFFFFFFFF, client ids 0 and -1; a NULL client, a NULL buffer, a closed descriptor, fd -1, a peer that
 * closed (EPIPE), two sends in a row, a non-blocking socket whose send buffer is already full (EAGAIN), and a non-blocking socket with a 2 KB send buffer that takes only part of a 60000 / 20000 byte message.
 * (fixed copy: the crash_ row is renamed reject_ - an unterminated topic array returns RT_ERROR)
 * Expected (CORRECT behaviour): the peer reads exactly one message: header (marker, sequence 1, flags RawBinary, control data, topic, empty reply topic, payload length) followed by the inLength
 * payload bytes, byte for byte; RT_OK only when the whole message went out; a bad argument returns RT_ERROR; EBADF -> the errno error; other failures RT_FAIL; the clientTopic array is
 * only read up to its end (a topic array without a terminating NUL must be rejected, not read past).
 * IMPORTANT (string over-read): rtString_Copy / strlen read pClient->clientTopic until a NUL; a 256 byte topic array with no NUL (crash_topic_array_not_terminated) is read past its end.
 * crash_* rows abort the original (run last, unforked). spec_* rows are wrong behaviour that does not abort: sendmsg is called once and a short count is not checked, so a message that the
 * socket took only partly (non-blocking socket, full send buffer) is reported as RT_OK while a torn message stays on the stream.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, scn, topick, len, raw, sub, cid} */
rs_case_t rs_suite[] = {
 {"ok_raw_message",                      1, 0, 100,    1, 4242u,       7},
 {"ok_not_raw_uses_client_id",           1, 0, 100,    0, 4242u,       7},
 {"ok_one_byte_payload",                 1, 0, 1,      1, 1u,          0},
 {"ok_payload_8192",                     1, 0, 8192,   1, 1u,          0},
 {"ok_payload_8193",                     1, 0, 8193,   1, 1u,          0},
 {"ok_payload_60000",                    1, 0, 60000,  1, 1u,          0},
 {"ok_sub_id_zero",                      1, 0, 10,     1, 0u,          5},
 {"ok_sub_id_max",                       1, 0, 10,     1, 0xFFFFFFFFu, 5},
 {"ok_client_id_negative",               1, 0, 10,     0, 9u,          -1},
 {"ok_client_id_zero",                   1, 0, 10,     0, 9u,          0},
 {"ok_topic_empty",                      1, 1, 10,     1, 3u,          3},
 {"ok_topic_255_chars",                  1, 2, 10,     1, 3u,          3},
 {"ok_topic_one_char",                   1, 4, 10,     0, 3u,          3},
 {"ok_two_sends_in_a_row",               9, 0, 500,    1, 6u,          3},
 {"ok_null_client",                      2, 0, 100,    1, 1u,          1},
 {"ok_null_buffer",                      3, 0, 100,    1, 1u,          1},
 {"ok_length_zero",                      4, 0, 0,      1, 1u,          1},
 {"ok_length_minus_1",                   4, 0, -1,     1, 1u,          1},
 {"ok_length_minus_100",                 4, 0, -100,   1, 1u,          1},
 {"ok_closed_descriptor_ebadf",          5, 0, 10,     1, 1u,          1},
 {"ok_fd_minus_1_ebadf",                 7, 0, 10,     1, 1u,          1},
 {"ok_peer_closed_epipe",                6, 0, 10,     1, 1u,          1},
 {"ok_nonblocking_send_buffer_full_fails", 10, 0, 100,  1, 1u,          1},
 /* wrong behaviour that does not abort (stay failing) */
 {"spec_partial_send_reported_as_ok",    8, 0, 60000,  1, 1u,          1},
 {"spec_partial_send_reported_as_ok_20k", 8, 0, 20000,  1, 1u,          1},
 /* abort the original (run last, unforked) */
 {"reject_topic_array_not_terminated",    1, 3, 10,     1, 1u,          1},
 {NULL, 0, 0, 0, 0, 0, 0}
};
