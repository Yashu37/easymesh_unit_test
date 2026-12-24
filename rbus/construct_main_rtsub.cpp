/*
 * TEST CASES / CONSTRUCTOR: construct_main_rtsub (fixed copy: the crash_ row is renamed reject_)
 *
 * main() of rtsub.c, command-line part: getopt_long(argc, argv, "r:v", {router -> 'r' (argument), verbose -> 'v'}) fills `router` (default RTMSG_DEFAULT_ROUTER_LOCATION) and dump_payload; when
 * argc == optind there is no subscription ("no subscription supplied", exit(0)); otherwise argv[argc-1] (the last non-option argument, glibc moves the non-options to the end) is the subscription expression handed to
 * rtConnection_AddListener, after rtConnection_Create(..., router).
 * Rows: {name, args, argc_mode}: args = the arguments after the program name, separated by '|' ("<empty>" = an empty argument, "~N" = N characters 'x'); argc_mode 0 = argc is the real number of arguments,
 * 1 = argc is 0 and argv is just {NULL} (a legal execve with an empty argument list), 2 = argc is 1 although more arguments follow in argv.
 * Expected (CORRECT behaviour): the router is the value of the last -r / --router (default otherwise), -v / --verbose sets the payload dump, unique long-option prefixes work, "--" and "-" are not options, unknown
 * options are ignored, the subscription is the last non-option argument and "no subscription supplied" + exit(0) when there is none - for every argc, including 0 and 1.
 * The runner has its own small parser (no getopt) for the expectation, checks the router, the dump flag, the subscription copy that reached rtConnection_AddListener and the exit.
 * IMPORTANT: crash_argc_zero - array underflow: with argc == 0 the check "argc == optind" is false (getopt leaves optind at 1), so argv[argc-1] = argv[-1] is read, before the start of the argv array.
 * crash_* rows abort the original (run last, unforked).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, args, argc_mode} */
ts_case_t ts_suite[] = {
 {"ok_subscription_only",                          "sub", 0},
 {"ok_no_arguments_no_subscription",               "", 0},
 {"ok_verbose_only_no_subscription",               "-v", 0},
 {"ok_router_with_value_only_no_subscription",     "-r|tcp://9.9.9.9:1", 0},
 {"ok_router_short_separate_value",                "-r|tcp://1.2.3.4:5|sub", 0},
 {"ok_router_short_attached_value",                "-rtcp://h:1|sub", 0},
 {"ok_router_long_separate_value",                 "--router|tcp://X:2|sub", 0},
 {"ok_router_long_equals_value",                   "--router=tcp://X:3|sub", 0},
 {"ok_router_long_unique_prefix_rou",              "--rou|tcp://X:4|sub", 0},
 {"ok_router_long_unique_prefix_r",                "--r|tcp://X:5|sub", 0},
 {"ok_verbose_short",                              "-v|sub", 0},
 {"ok_verbose_long",                               "--verbose|sub", 0},
 {"ok_verbose_long_prefix_verb",                   "--verb|sub", 0},
 {"ok_verbose_long_prefix_v",                      "--v|sub", 0},
 {"ok_bundled_verbose_and_router",                 "-vr|tcp://B:6|sub", 0},
 {"ok_bundled_router_takes_rest_as_value",         "-rv|sub", 0},
 {"ok_option_after_subscription",                  "sub|-v", 0},
 {"ok_options_around_subscription",                "-v|sub|-r|tcp://A:7", 0},
 {"ok_two_subscriptions_last_wins",                "first|second", 0},
 {"ok_double_dash_makes_option_a_subscription",    "--|-v", 0},
 {"ok_double_dash_without_subscription",           "-v|--", 0},
 {"ok_single_dash_is_a_subscription",              "-", 0},
 {"ok_router_value_starting_with_dash",            "-r|-v|sub", 0},
 {"ok_router_given_twice_last_wins",               "-r|tcp://first|-r|tcp://second|sub", 0},
 {"ok_unknown_short_option_ignored",               "-x|sub", 0},
 {"ok_unknown_long_option_ignored",                "--bogus|sub", 0},
 {"ok_missing_router_value_after_subscription",    "sub|-r", 0},
 {"ok_missing_router_value_long",                  "sub|--router", 0},
 {"ok_verbose_long_with_value_is_an_error",        "--verbose=1|sub", 0},
 {"ok_empty_subscription_string",                  "<empty>", 0},
 {"ok_empty_router_value",                         "-r|<empty>|sub", 0},
 {"ok_subscription_4000_chars",                    "~4000", 0},
 {"ok_router_4000_chars_and_subscription",         "-r|~4000|sub", 0},
 {"ok_many_options_then_subscription",             "-v|-v|-v|-r|tcp://m|-v|--verbose|sub", 0},
 {"ok_argc_is_one_extra_arguments_ignored",        "-v|sub", 2},
 /* the original reads argv[-1] here (crash_argc_zero_reads_argv_minus_one); the fixed copy prints "no subscription supplied" and exits */
 {"reject_argc_zero_does_not_read_argv_minus_one",          "", 1},
 {NULL, NULL, 0}
};
