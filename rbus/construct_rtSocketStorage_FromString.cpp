/*
 * TEST CASES / CONSTRUCTOR: construct_rtSocketStorage_FromString
 *
 * rtSocketStorage_FromString(ss, addr): "unix://<path>" fills a sockaddr_un (path cut to its 108 bytes); "tcp://<host>:<port>" fills a sockaddr_in / sockaddr_in6: the port is the text after the
 * LAST ':' (strtol, cast to uint16_t), the host (< 128 characters, copied into the local char ip[128]) is a numeric IPv4 / IPv6 address or, when rtSocket_IsNumeric says "not numeric", the name of
 * a network interface whose IPv4 address is looked up (rtSocket_InterfaceNameToAddress into the local char temp[64]); anything else returns RT_ERROR_INVALID_ARG.
 * Each row (fs_case_t: addr, generated host / path length, NULL ss): unix paths of 0, 1, 107, 108 and 5000 characters; tcp hosts: dotted quads (valid, boundary, invalid octets, too few / many,
 * leading zeros, empty), IPv6 forms, the interface "lo" and an unknown one, hosts of 126, 127, 128, 129 and 5000 characters, names that start with a digit, ports 0, 1, 65535, 65536, 70000, empty,
 * non-numeric and negative; schemes: none, "tcp:/", "TCP://", empty, only "tcp://"; and (last) a NULL address / NULL storage.
 * (fixed copy: the crash_ rows are renamed reject_ - a NULL address / storage returns RT_ERROR_INVALID_ARG)
 * Expected (CORRECT behaviour, independent reference in the runner): a well formed address fills exactly the right family, port (network order), and address and returns RT_OK; a malformed one
 * (unknown scheme, no port separator, host of 128 or more characters, an invalid numeric host, an invalid port) returns RT_ERROR_INVALID_ARG (or the lookup error for an unknown interface) and
 * is never reported as success while the storage is left unfilled; NULL arguments return RT_ERROR_INVALID_ARG.
 * IMPORTANT: none - the host copy is bounded (ipLength >= sizeof(ip) rejected before memcpy), temp[64] / ifr_name are filled by the bounded rtString_Copy, and the unix path copy is bounded by
 * sizeof(sun_path). crash_* rows abort the original (run last, unforked): a NULL addr goes to strncmp, a NULL storage is written. spec_* rows are wrong behaviour that does not abort:
 * (1) a numeric looking host that is not a valid address ("999.1.1.1", "1.2.3", "", "1abc") falls through both inet_pton calls and the function returns RT_OK without filling the storage
 * (rtSocket_IsNumeric tests isdigit(s[0]) instead of isdigit(s[i]), and the ret == 0 branch of the IPv6 parse has no error return); (2) the IPv6 forms that do not start with a digit
 * ("::1", "fe80::1") are never parsed because they are treated as interface names; (3) a port above 65535 wraps (65536 -> 0), a non-numeric port is accepted as 0 and a negative one wraps.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, addr, gen, genlen, null_ss} */
fs_case_t fs_suite[] = {
 {"ok_tcp_v4_loopback",              "tcp://127.0.0.1:1883",        0, 0, 0},
 {"ok_tcp_v4_any",                   "tcp://0.0.0.0:1883",          0, 0, 0},
 {"ok_tcp_v4_broadcast",             "tcp://255.255.255.255:80",    0, 0, 0},
 {"ok_tcp_v4_port_0",                "tcp://10.0.0.1:0",            0, 0, 0},
 {"ok_tcp_v4_port_1",                "tcp://10.0.0.1:1",            0, 0, 0},
 {"ok_tcp_v4_port_65535",            "tcp://10.0.0.1:65535",        0, 0, 0},
 {"ok_tcp_v4_port_leading_zeros",    "tcp://10.0.0.1:0080",         0, 0, 0},
 {"ok_tcp_v6_digit_start",           "tcp://2001:db8::1:1883",      0, 0, 0},
 {"ok_tcp_v6_full",                  "tcp://2001:0db8:0000:0000:0000:0000:0000:0001:443", 0, 0, 0},
 {"ok_tcp_interface_lo",             "tcp://lo:1883",               0, 0, 0},
 {"ok_tcp_unknown_interface",        "tcp://nosuchif0:1883",        0, 0, 0},
 {"ok_tcp_interface_name_15_chars",  "tcp://abcdefghijklmno:1883",  0, 0, 0},
 {"ok_tcp_interface_name_16_chars",  "tcp://abcdefghijklmnop:1883", 0, 0, 0},
 {"ok_tcp_host_126_chars",           NULL, 1, 126, 0},
 {"ok_tcp_host_127_chars",           NULL, 1, 127, 0},
 {"ok_tcp_host_128_chars_rejected",  NULL, 1, 128, 0},
 {"ok_tcp_host_129_chars_rejected",  NULL, 1, 129, 0},
 {"ok_tcp_host_5000_chars_rejected", NULL, 1, 5000, 0},
  {"ok_tcp_numeric_host_128_chars",   NULL, 3, 128, 0},
 {"ok_tcp_numeric_host_5000_chars",  NULL, 3, 5000, 0},
 {"ok_tcp_no_port_separator",        "tcp://127.0.0.1",             0, 0, 0},
 {"ok_tcp_only_scheme",              "tcp://",                      0, 0, 0},
  {"ok_unix_short",                   "unix:///tmp/rtrouted",        0, 0, 0},
 {"ok_unix_empty_path",              "unix://",                     0, 0, 0},
 {"ok_unix_one_char",                "unix://x",                    0, 0, 0},
 {"ok_unix_path_107_chars",          NULL, 2, 107, 0},
 {"ok_unix_path_108_chars_cut",      NULL, 2, 108, 0},
 {"ok_unix_path_109_chars_cut",      NULL, 2, 109, 0},
 {"ok_unix_path_5000_chars_cut",     NULL, 2, 5000, 0},
 {"ok_scheme_missing",               "127.0.0.1:1883",              0, 0, 0},
 {"ok_scheme_empty_string",          "",                            0, 0, 0},
 {"ok_scheme_upper_case",            "TCP://127.0.0.1:1883",        0, 0, 0},
 {"ok_scheme_tcp_one_slash",         "tcp:/127.0.0.1:1883",         0, 0, 0},
 {"ok_scheme_udp",                   "udp://127.0.0.1:1883",        0, 0, 0},
 {"ok_scheme_unix_one_slash",        "unix:/tmp/x",                 0, 0, 0},
 /* wrong behaviour that does not abort (stay failing) */
 {"spec_v4_octet_999",               "tcp://999.1.1.1:1883",        0, 0, 0},
 {"spec_v4_octet_256",               "tcp://256.0.0.1:1883",        0, 0, 0},
 {"spec_v4_three_octets",            "tcp://1.2.3:1883",            0, 0, 0},
 {"spec_v4_five_octets",             "tcp://1.2.3.4.5:1883",        0, 0, 0},
 {"spec_v4_leading_zero_octet",      "tcp://1.2.3.04:1883",         0, 0, 0},
 {"spec_v4_only_dots",               "tcp://...:1883",              0, 0, 0},
 {"spec_numeric_host_127_chars",      NULL, 3, 127, 0},
 {"spec_scheme_only_one_colon",       "tcp://:",                     0, 0, 0},
 {"spec_host_empty",                 "tcp://:1883",                 0, 0, 0},
 {"spec_host_digit_then_letters",    "tcp://1abc:1883",             0, 0, 0},
 {"spec_v6_loopback_not_parsed",     "tcp://::1:1883",              0, 0, 0},
 {"spec_v6_fe80_not_parsed",         "tcp://fe80::1:1883",          0, 0, 0},
 {"spec_v6_digit_start_invalid",     "tcp://2001:zz::1:1883",       0, 0, 0},
 {"spec_port_65536_wraps_to_0",      "tcp://10.0.0.1:65536",        0, 0, 0},
 {"spec_port_70000_wraps",           "tcp://10.0.0.1:70000",        0, 0, 0},
 {"spec_port_non_numeric_is_0",      "tcp://10.0.0.1:abc",          0, 0, 0},
 {"spec_port_empty_is_0",            "tcp://10.0.0.1:",             0, 0, 0},
 {"spec_port_negative_wraps",        "tcp://10.0.0.1:-1",           0, 0, 0},
 /* abort the original (run last, unforked) */
 {"reject_null_addr",                 NULL, 0, 0, 0},
 {"reject_null_ss_unix",              "unix:///tmp/x",               0, 0, 1},
 {"reject_null_ss_tcp",               "tcp://127.0.0.1:1883",        0, 0, 1},
 {NULL, NULL, 0, 0, 0}
};
