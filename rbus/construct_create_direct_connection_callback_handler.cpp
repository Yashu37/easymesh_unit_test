/*
 * TEST CASES / CONSTRUCTOR: construct_create_direct_connection_callback_handler
 *
 * _create_direct_connection_callback_handler(handle, request, response): the request carries consumerName, consumerPID, paramName and consumerToBrokerConf. The parameter is
 * looked up (missing -> ENTRY_NOT_FOUND). A conf starting with "unix" gives the daemon address "unix:///tmp/.direct_<program>_<consumer>" (cut to 255 characters); any other
 * conf must be "tcp://<host>:<port>": the host part (up to the last ':' found after the first 6 characters) is copied into ip[128] and the address becomes "<host>:<random port
 * >= 8080>"; a conf without that ':' is INVALID_PARAM. On success the private listener is started and the response holds: ret, the connection's return address, the daemon
 * address.
 * Element tree: Device.Prop only. Inputs crossed: unix confs, tcp confs whose host part is 0 .. 130+ characters (ip[128]), confs without a ':' / shorter than 6 characters /
 * empty, consumer names of 0 .. 300 characters, missing request items, NULL handle / request / response / connection.
 * spec_tcp_host_ipv4 / _one_char / _ip_len_127 stay failing after the fix (the wrong-behaviour truncation is not repaired).
 * Expected (CORRECT behaviour): the response and listener call of the reference in the runner; the address before the last ':' ("tcp://host", p - conf characters) is copied whole (spec_tcp_* rows: the original drops its last
 * character because rtString_Copy(ip, conf, p - conf) copies p - conf - 1 characters; they stay failing); a conf that is too short, has no ':' or an address part longer than 127 characters
 * is INVALID_PARAM and nothing is started; an incomplete request is INVALID_PARAM; NULL arguments are refused.
 * IMPORTANT array overflow: an address part (p - conf, counting "tcp://") of 129 characters or more overflows ip[128]; IMPORTANT string over-read: a conf shorter than 6 characters is searched
 * from conf + 6, past its NUL. Rows named reject_* aborted the original; they pass with fixes 1-6.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, cn, cnpad, param, conf_pre, conf_pad, conf_post, bad, nulls}; consumerName = cn + cnpad 'c'; conf = conf_pre + conf_pad 'h' + conf_post */
cdc_case_t cdc_suite[] = {
 {"ok_unix_conf",                     "consumer", 0, "Device.Prop", "unix:///tmp/x", 0, "", 0, 0},
 {"ok_unix_prefix_only",              "consumer", 0, "Device.Prop", "unix", 0, "", 0, 0},
 {"ok_unix_empty_consumer",           "", 0, "Device.Prop", "unix:///tmp/x", 0, "", 0, 0},
 {"ok_unix_consumer_len_230",         "c", 229, "Device.Prop", "unix:///tmp/x", 0, "", 0, 0},
 {"ok_unix_consumer_len_300_cut",     "c", 299, "Device.Prop", "unix:///tmp/x", 0, "", 0, 0},
 {"ok_unix_consumer_len_1000_cut",    "c", 999, "Device.Prop", "unix:///tmp/x", 0, "", 0, 0},
 {"ok_param_missing",                 "consumer", 0, "Device.Missing", "unix:///tmp/x", 0, "", 0, 0},
 {"ok_param_missing_tcp",             "consumer", 0, "Device.Missing", "tcp://127.0.0.1:10001", 0, "", 0, 0},
 {"ok_tcp_without_colon",             "consumer", 0, "Device.Prop", "tcp://localhost", 0, "", 0, 0},
 {"ok_tcp_colon_inside_scheme_only",  "consumer", 0, "Device.Prop", "tcp:", 0, "//host", 0, 0},
 {"ok_conf_len_6_no_colon",           "consumer", 0, "Device.Prop", "abcdef", 0, "", 0, 0},
 /* wrong behaviour on the original (stay failing): the host loses its last character */
 {"spec_tcp_host_ipv4",               "consumer", 0, "Device.Prop", "tcp://127.0.0.1:10001", 0, "", 0, 0},
 {"spec_tcp_host_one_char",           "consumer", 0, "Device.Prop", "tcp://h", 0, ":1", 0, 0},
 {"spec_tcp_host_ip_len_128",         "consumer", 0, "Device.Prop", "tcp://", 122, ":10001", 0, 0},
 {"spec_tcp_host_ip_len_127",         "consumer", 0, "Device.Prop", "tcp://", 121, ":10001", 0, 0},
 /* ---- aborted the original, fixed ---- */
 {"reject_overflow_ip_len_129",        "consumer", 0, "Device.Prop", "tcp://", 123, ":10001", 0, 0},
 {"reject_overflow_ip_len_130",        "consumer", 0, "Device.Prop", "tcp://", 124, ":10001", 0, 0},
 {"reject_overflow_ip_len_400",        "consumer", 0, "Device.Prop", "tcp://", 394, ":10001", 0, 0},
 {"reject_overflow_ip_len_1000",       "consumer", 0, "Device.Prop", "tcp://", 994, ":10001", 0, 0},
 {"reject_overread_conf_empty",        "consumer", 0, "Device.Prop", "", 0, "", 0, 0},
 {"reject_overread_conf_len_1",        "consumer", 0, "Device.Prop", "a", 0, "", 0, 0},
 {"reject_overread_conf_len_3",        "consumer", 0, "Device.Prop", "tcp", 0, "", 0, 0},
 {"reject_overread_conf_len_5",        "consumer", 0, "Device.Prop", "tcp:/", 0, "", 0, 0},
 {"reject_missing_conf_null_string",   "consumer", 0, "Device.Prop", "unix", 0, "", 2, 0},
 {"reject_missing_param_null_string",  "consumer", 0, "Device.Prop", "unix", 0, "", 1, 0},
 {"reject_empty_request_null_strings", "consumer", 0, "Device.Prop", "unix", 0, "", 3, 0},
 {"reject_null_handle",                "consumer", 0, "Device.Prop", "unix:///tmp/x", 0, "", 0, 1},
 {"reject_null_request",               "consumer", 0, "Device.Prop", "unix:///tmp/x", 0, "", 0, 2},
 {"reject_null_response",              "consumer", 0, "Device.Prop", "unix:///tmp/x", 0, "", 0, 3},
 {"reject_null_connection",            "consumer", 0, "Device.Prop", "unix:///tmp/x", 0, "", 0, 4},
 {NULL, "", 0, "", "", 0, "", 0, 0}
};
