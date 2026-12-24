/*
 * TEST CASES / CONSTRUCTOR: construct_rtRouted_SendMessage (fixed copy: the crash_ rows are renamed reject_)
 *
 * rtRouted_SendMessage(request_hdr, message, skipClient) (rtrouted.c): serialises the rtMessage (rtMessage_ToByteArray), sets request_hdr->payload_length, looks the topic up in the routing tree
 * (rtRoutingTree_GetTopicRoutes) and for every route that has a subscription with a client (other than skipClient) sets request_hdr->control_data = subscription->id, encodes the header into
 * client->send_buffer and sends {header, payload} with sendmsg() through the local array struct iovec send_vec[2]. EBADF -> rtErrorFromErrno, other send errors -> RT_FAIL (+ rtRouted_PrintClientInfo);
 * no destination -> RT_FAIL unless the topic is "_RTROUTED.ADVISORY".
 * Rows: {name, kind, a, b}: 1 one destination (a = payload text length), 2 two destinations, 3 the only destination is skipClient, 4 two destinations and the first is skipClient, 5 no route, 6 no route but the
 * advisory topic, 7 route without subscription, 8 subscription without client, 9 closed socket (EBADF), 10 peer closed (EPIPE), 11 full non-blocking socket (EAGAIN), 12 same with a skipClient (two client dumps),
 * 13 payload far larger than the socket buffer (short sendmsg, a = text length), 14 table topic without the {i} suffix, 15 partial path "Device.P." (two routes), 16 topic with `a` tokens, 17 one token of `a`
 * characters, 18 empty topic, 19 only the parent of the registered topic, 20 three destinations, the second has a closed socket, 21 three destinations, the first peer is closed, 22 payload text of `a` characters;
 * 30 NULL request_hdr, 31 NULL message (header only, payload_length 0, RT_OK), 32 destination whose send_buffer is NULL, 33 topic holding 256 non-NUL bytes with the whole header non-NUL.
 * The runner reads every destination socket, decodes the header with rtMessageHeader_Decode and compares topic, reply_topic, sequence number, flags, control_data (= that destination's subscription id),
 * payload_length and the payload bytes with its own expectation; it also checks the return code, the number of client dumps and that request_hdr->payload_length was set.
 * Expected (CORRECT behaviour): every destination gets exactly one correct message; a failure on one destination is reported (return code) without stopping the others; a short sendmsg is not reported as RT_OK;
 * NULL request_hdr / NULL send_buffer are rejected; an unterminated topic is not read past its array.
 * IMPORTANT: crash_unterminated_topic - string over-read: request_hdr->topic[256] without NUL is passed to rtRoutingTree_GetTopicRoutes, whose failure log prints it with %s.
 * crash_* rows abort the original (run last, unforked). spec_* rows are wrong behaviour that does not abort.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, kind, a, b} */
sm_case_t sm_suite[] = {
 {"ok_one_destination_short_payload",           1,    5, 0},
 {"ok_one_destination_payload_100",             1,  100, 0},
 {"ok_one_destination_payload_4000",            1, 4000, 0},
 {"ok_one_destination_payload_9000",            1, 9000, 0},
 {"ok_two_destinations_same_topic",             2,    8, 0},
 {"ok_only_destination_is_skip_client",         3,    8, 0},
 {"ok_first_of_two_is_skip_client",             4,    8, 0},
 {"ok_no_route_fails",                          5,    8, 0},
 {"ok_advisory_topic_without_route_is_ok",      6,    8, 0},
 {"ok_route_without_subscription_fails",        7,    8, 0},
 {"ok_subscription_without_client_fails",       8,    8, 0},
 {"ok_closed_socket_returns_ebadf_error",       9,    8, 0},
 {"ok_closed_peer_fails_and_dumps_client",     10,    8, 0},
 {"ok_full_socket_fails_and_dumps_client",     11,    8, 0},
 {"ok_full_socket_with_skip_client_dumps_both",12,    8, 0},
 {"ok_table_topic_without_index_reaches_row_route", 14, 8, 0},
 {"ok_partial_path_reaches_all_sub_routes",    15,    8, 0},
 {"ok_topic_with_31_tokens",                   16,   31, 0},
 {"ok_topic_with_32_tokens",                   16,   32, 0},
 {"ok_topic_with_33_tokens_is_rejected",       16,   33, 0},
 {"ok_topic_single_token_255_chars",           17,  255, 0},
 {"ok_empty_topic_fails",                      18,    8, 0},
 {"ok_parent_topic_has_no_route",              19,    8, 0},
 {"ok_failure_on_second_destination_does_not_stop_third", 20, 8, 0},
 {"ok_failure_on_first_destination_does_not_stop_others", 21, 8, 0},
 {"ok_payload_text_1",                         22,    1, 0},
 {"ok_null_message_sends_header_only",         31,    8, 0},   /* rtMessage_ToByteArray(NULL) sets buffer NULL and size 0: empty payload, no crash */
 {"ok_payload_text_7000",                      22, 7000, 0},
 /* wrong behaviour that does not abort (stay failing) */
 {"spec_short_sendmsg_is_reported_as_ok",      13,2000000, 0},
 /* the original aborts here (crash_null_request_header, crash_destination_without_send_buffer, crash_unterminated_topic); the fixed copy rejects them */
 {"reject_null_request_header",                 30,    8, 0},
 {"reject_destination_without_send_buffer",     32,    8, 0},
 {"reject_unterminated_topic",                  33,    8, 0},
 {NULL, 0, 0, 0}
};
