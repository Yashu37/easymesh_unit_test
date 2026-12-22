/*
 * TEST CASES / CONSTRUCTOR: construct_main_rtrouted
 *
 * Option parsing of the rtrouted main(): -f/--foreground, -d/--no-delay, -l/--log-level <level>, -r/--debug-route (adds a ">" route), -s/--socket <name> (appended to the 5 entry
 * socket_name array), -c/--config <file>, -h/--help; then the first name that starts with "unix" is swapped with socket_name[0].
 * Each row is {name, args ('|' separated), expected listener count, expected names ('|' joined, after the unix move), foreground, no-delay, config file, last log level (-1 none, -2 unchanged),
 * number of debug routes, number of help calls}; the expected values are written by hand from the documented options and GNU getopt_long rules (bundling "-fd", "--opt=value", unique prefixes,
 * permutation of non-options, "--" ends options, unknown option ignored, missing argument ignored).
 * Rows: defaults; every option short and long; options in several forms; 1..5 -s names; where the unix name ends up (first, middle, last, two unix names, "unix" itself, "uni" is not unix,
 * the empty string); log levels incl. an unknown one; repeated options (last wins); unknown option; missing argument; non-option words; "--".
 * (fixed copy: the crash_ rows are renamed reject_ - the 6th and later -s are ignored with a warning)
 * Expected (CORRECT behaviour): at most RTMSG_MAX_LISTENING_SOCKETS (5) names are stored; extra -s options are ignored.
 * IMPORTANT: crash_six_listener_sockets / crash_eight_listener_sockets / crash_many_listener_sockets: every -s does socket_name[num_listeners++] = optarg with no bound, so the 6th -s writes
 * past the 5 entry local array (stack-buffer-overflow, WRITE) and the unix search loop then also reads past it.
 * crash_* rows abort the original (run last, unforked).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define DEFCFG "/etc/rtrouted.conf"
/* {name, args, n, names, fg, nodelay, cfg, level, routes, help} */
mn_case_t mn_suite[] = {
 {"ok_no_arguments",                       "",                                           0, "",                     0, 1, DEFCFG, -1, 0, 0},
 {"ok_foreground_short",                   "-f",                                         0, "",                     1, 1, DEFCFG, -1, 0, 0},
 {"ok_foreground_long",                    "--foreground",                               0, "",                     1, 1, DEFCFG, -1, 0, 0},
 {"ok_no_delay_short",                     "-d",                                         0, "",                     0, 0, DEFCFG, -1, 0, 0},
 {"ok_no_delay_long",                      "--no-delay",                                 0, "",                     0, 0, DEFCFG, -1, 0, 0},
 {"ok_bundled_short_options",              "-fd",                                        0, "",                     1, 0, DEFCFG, -1, 0, 0},
 {"ok_config_short",                       "-c|/tmp/x.conf",                             0, "",                     0, 1, "/tmp/x.conf", -1, 0, 0},
 {"ok_config_attached",                    "-c/tmp/y.conf",                              0, "",                     0, 1, "/tmp/y.conf", -1, 0, 0},
 {"ok_config_long_equals",                 "--config=/tmp/z.conf",                       0, "",                     0, 1, "/tmp/z.conf", -1, 0, 0},
 {"ok_config_long_separate",               "--config|/tmp/w.conf",                       0, "",                     0, 1, "/tmp/w.conf", -1, 0, 0},
 {"ok_config_last_wins",                   "-c|/a|-c|/b",                                0, "",                     0, 1, "/b", -1, 0, 0},
 {"ok_one_unix_socket",                    "-s|unix:///tmp/rtrouted",                    1, "unix:///tmp/rtrouted", 0, 1, DEFCFG, -1, 0, 0},
 {"ok_one_tcp_socket",                     "-s|tcp://127.0.0.1:10001",                   1, "tcp://127.0.0.1:10001", 0, 1, DEFCFG, -1, 0, 0},
 {"ok_socket_long_equals",                 "--socket=tcp://10.0.0.1:1",                  1, "tcp://10.0.0.1:1",     0, 1, DEFCFG, -1, 0, 0},
 {"ok_socket_unique_prefix",               "--sock=tcp://a:1",                           1, "tcp://a:1",            0, 1, DEFCFG, -1, 0, 0},
 {"ok_two_tcp_sockets_keep_order",         "-s|tcp://a:1|-s|tcp://b:2",                  2, "tcp://a:1|tcp://b:2",  0, 1, DEFCFG, -1, 0, 0},
 {"ok_unix_second_moves_to_front",         "-s|tcp://a:1|-s|unix://b",                   2, "unix://b|tcp://a:1",   0, 1, DEFCFG, -1, 0, 0},
 {"ok_unix_middle_moves_to_front",         "-s|tcp://a:1|-s|unix://b|-s|tcp://c:3",      3, "unix://b|tcp://a:1|tcp://c:3", 0, 1, DEFCFG, -1, 0, 0},
 {"ok_unix_first_stays",                   "-s|unix://a|-s|tcp://b:2",                   2, "unix://a|tcp://b:2",   0, 1, DEFCFG, -1, 0, 0},
 {"ok_two_unix_only_first_moves",          "-s|tcp://x:1|-s|unix://a|-s|unix://b",       3, "unix://a|tcp://x:1|unix://b", 0, 1, DEFCFG, -1, 0, 0},
 {"ok_word_unix_alone_is_unix",            "-s|tcp://a:1|-s|unix",                       2, "unix|tcp://a:1",       0, 1, DEFCFG, -1, 0, 0},
 {"ok_word_uni_is_not_unix",               "-s|tcp://a:1|-s|uni",                        2, "tcp://a:1|uni",        0, 1, DEFCFG, -1, 0, 0},
 {"ok_empty_socket_name",                  "-s|",                                        1, "",                     0, 1, DEFCFG, -1, 0, 0},
 {"ok_five_sockets_unix_last",             "-s|t1|-s|t2|-s|t3|-s|t4|-s|unix://u",        5, "unix://u|t2|t3|t4|t1", 0, 1, DEFCFG, -1, 0, 0},
 {"ok_five_sockets_no_unix",               "-s|t1|-s|t2|-s|t3|-s|t4|-s|t5",              5, "t1|t2|t3|t4|t5",       0, 1, DEFCFG, -1, 0, 0},
 {"ok_log_level_debug",                    "-l|debug",                                   0, "",                     0, 1, DEFCFG, 0, 0, 0},
 {"ok_log_level_long_error",               "--log-level=error",                          0, "",                     0, 1, DEFCFG, 3, 0, 0},
 {"ok_log_level_case_insensitive",         "-l|WARN",                                    0, "",                     0, 1, DEFCFG, 2, 0, 0},
 {"ok_log_level_unknown_keeps_level",      "-l|bogus",                                   0, "",                     0, 1, DEFCFG, -2, 0, 0},
 {"ok_log_level_last_wins",                "-l|fatal|-l|info",                           0, "",                     0, 1, DEFCFG, 1, 0, 0},
 {"ok_debug_route_short",                  "-r",                                         0, "",                     0, 1, DEFCFG, -1, 1, 0},
 {"ok_debug_route_twice",                  "-r|-r",                                      0, "",                     0, 1, DEFCFG, -1, 2, 0},
 {"ok_debug_route_long",                   "--debug-route",                              0, "",                     0, 1, DEFCFG, -1, 1, 0},
 {"ok_help_short",                         "-h",                                         0, "",                     0, 1, DEFCFG, -1, 0, 1},
 {"ok_help_long",                          "--help",                                     0, "",                     0, 1, DEFCFG, -1, 0, 1},
 {"ok_unknown_option_ignored",             "-x|-f",                                      0, "",                     1, 1, DEFCFG, -1, 0, 0},
 {"ok_unknown_long_option_ignored",        "--bogus|-d",                                 0, "",                     0, 0, DEFCFG, -1, 0, 0},
 {"ok_missing_socket_argument",            "-s",                                         0, "",                     0, 1, DEFCFG, -1, 0, 0},
 {"ok_missing_long_socket_argument",       "--socket",                                   0, "",                     0, 1, DEFCFG, -1, 0, 0},
 {"ok_non_option_words_skipped",           "foo|-f|bar",                                 0, "",                     1, 1, DEFCFG, -1, 0, 0},
 {"ok_double_dash_ends_options",           "--|-f",                                      0, "",                     0, 1, DEFCFG, -1, 0, 0},
 {"ok_foreground_unique_prefix",           "--fore",                                     0, "",                     1, 1, DEFCFG, -1, 0, 0},
 {"ok_everything_together",                "-f|-d|-r|-l|debug|-c|/c.conf|-s|tcp://a:1|--socket=unix://u", 2, "unix://u|tcp://a:1", 1, 0, "/c.conf", 0, 1, 0},
 /* abort the original (run last, unforked) */
 {"reject_six_listener_sockets",            "-s|t1|-s|t2|-s|t3|-s|t4|-s|t5|-s|t6",        5, "t1|t2|t3|t4|t5",       0, 1, DEFCFG, -1, 0, 0},
 {"reject_six_listener_sockets_unix_last",  "-s|t1|-s|t2|-s|t3|-s|t4|-s|t5|-s|unix://u",  5, "t1|t2|t3|t4|t5",       0, 1, DEFCFG, -1, 0, 0},
 {"reject_eight_listener_sockets",          "-s|t1|-s|t2|-s|t3|-s|t4|-s|t5|-s|t6|-s|t7|-s|t8", 5, "t1|t2|t3|t4|t5",  0, 1, DEFCFG, -1, 0, 0},
 {NULL, NULL, 0, NULL, 0, 0, NULL, 0, 0, 0}
};
