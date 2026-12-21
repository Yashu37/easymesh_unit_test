/*
 * TEST CASES / CONSTRUCTOR: construct_rtLogPrintf
 *
 * rtLogPrintf(level, mod, file, line, format, ...): formats the message with vsnprintf into the local char buff[1024] (at most 1023 bytes incl. the NUL); when the result does not fit
 * (n > 1023) the text is cut to 1020 characters followed by "..." (message length 1023); buff[1023] is always NUL. With a log handler installed the handler gets (level, "", 0, thread id, buff) whatever
 * the level; without one a line "HH:MM:SS.uuuuuu  <mod> <LEVEL> <file without dir>:<line> -- Thread-<tid>: <message>" is printed to stdout when level >= sLevel (default WARN).
 * Each row (lp_case_t: scn, level, modk, filek, fmtk, msglen, slevel): message lengths 0, 1, 1021, 1022, 1023, 1024, 1025, 2000, 5000 and 100000 characters, "%2000d", three arguments
 * (3 x 340 characters), a NULL "%s" argument, a NULL format, an invalid wide character ("%ls"), NULL / empty / 300 character module, NULL / dirless / "dir/" file names, levels
 * DEBUG..FATAL and out of range, both the handler path and the printed path.
 * (fixed copy: the crash_ rows are renamed reject_ - a NULL format logs an empty message)
 * Expected (CORRECT behaviour): the message reaches the handler / the line complete up to 1022 characters; a longer one is cut to 1020 characters + "..."; level
 * filtering and the file name trimming as above; a NULL mod / file / "%s" argument must not crash; a NULL format must not crash; nothing is written outside buff.
 * IMPORTANT: none - the vsnprintf size (1023) and the final buff[1023] / buff[1020..1022] writes stay inside buff[1024]. crash_* rows abort the original (run last, unforked):
 * a NULL format string goes straight to vsnprintf (NULL pointer, not IMPORTANT). spec_* rows are wrong behaviour that does not abort: a message of EXACTLY 1023 characters is cut to
 * 1022 without the "..." (the test n > 1023 should be n >= 1023), so the cut is silent.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, scn, level, modk, filek, fmtk, msglen, slevel} */
lp_case_t lp_suite[] = {
 {"ok_handler_short",                    1, RT_LOG_INFO,  0, 0, 0, 12,     2},
 {"ok_handler_empty_message",            1, RT_LOG_INFO,  0, 0, 6, 0,      2},
 {"ok_handler_empty_text_arg",           1, RT_LOG_INFO,  0, 0, 0, 0,      2},
 {"ok_handler_one_char",                 1, RT_LOG_ERROR, 0, 0, 0, 1,      2},
 {"ok_handler_1021_chars",               1, RT_LOG_INFO,  0, 0, 0, 1021,   2},
 {"ok_handler_1022_chars_fits",          1, RT_LOG_INFO,  0, 0, 0, 1022,   2},
 {"ok_handler_1024_chars_cut",           1, RT_LOG_INFO,  0, 0, 0, 1024,   2},
 {"ok_handler_1025_chars_cut",           1, RT_LOG_INFO,  0, 0, 0, 1025,   2},
 {"ok_handler_2000_chars_cut",           1, RT_LOG_INFO,  0, 0, 0, 2000,   2},
 {"ok_handler_5000_chars_cut",           1, RT_LOG_INFO,  0, 0, 0, 5000,   2},
 {"ok_handler_100000_chars_cut",         1, RT_LOG_INFO,  0, 0, 0, 100000, 2},
 {"ok_handler_width_2000",               1, RT_LOG_INFO,  0, 0, 3, 0,      2},
 {"ok_handler_three_args",               1, RT_LOG_INFO,  0, 0, 7, 1020,   2},
 {"ok_handler_three_args_long",          1, RT_LOG_INFO,  0, 0, 7, 3000,   2},
 {"ok_handler_number",                   1, RT_LOG_INFO,  0, 0, 2, 0,      2},
 {"ok_handler_null_text_argument",       1, RT_LOG_INFO,  0, 0, 5, 0,      2},
 {"ok_handler_invalid_wide_char",        1, RT_LOG_INFO,  0, 0, 4, 0,      2},
 {"ok_handler_level_debug_below_slevel", 1, RT_LOG_DEBUG, 0, 0, 0, 12,     2},
 {"ok_handler_level_fatal",              1, RT_LOG_FATAL, 0, 0, 0, 12,     2},
 {"ok_handler_level_out_of_range",       1, 77,           0, 0, 0, 12,     2},
 {"ok_handler_null_mod_and_file",        1, RT_LOG_INFO,  1, 1, 0, 12,     2},
 {"ok_printed_normal",                   2, RT_LOG_WARN,  0, 0, 0, 12,     2},
 {"ok_printed_level_equal_slevel",       2, RT_LOG_ERROR, 0, 0, 0, 12,     3},
 {"ok_printed_below_slevel_nothing",     2, RT_LOG_INFO,  0, 0, 0, 12,     2},
 {"ok_printed_debug_with_debug_slevel",  2, RT_LOG_DEBUG, 0, 0, 0, 12,     0},
 {"ok_printed_fatal_with_fatal_slevel",  2, RT_LOG_FATAL, 0, 0, 0, 12,     4},
 {"ok_printed_level_out_of_range",       2, 77,           0, 0, 0, 12,     2},
 {"ok_printed_1022_chars",               2, RT_LOG_WARN,  0, 0, 0, 1022,   2},
 {"ok_printed_5000_chars_cut",           2, RT_LOG_WARN,  0, 0, 0, 5000,   2},
 {"ok_printed_file_without_dir",         2, RT_LOG_WARN,  0, 2, 0, 12,     2},
 {"ok_printed_file_ends_with_slash",     2, RT_LOG_WARN,  0, 3, 0, 12,     2},
 {"ok_printed_null_file",                2, RT_LOG_WARN,  0, 1, 0, 12,     2},
 {"ok_printed_null_mod",                 2, RT_LOG_WARN,  1, 0, 0, 12,     2},
 {"ok_printed_mod_300_chars",            2, RT_LOG_WARN,  2, 0, 0, 12,     2},
 {"ok_printed_null_text_argument",       2, RT_LOG_WARN,  0, 0, 5, 0,      2},
 /* wrong behaviour that does not abort (stay failing) */
 {"spec_handler_1023_chars_cut_silently", 1, RT_LOG_INFO, 0, 0, 0, 1023,   2},
 {"spec_printed_1023_chars_cut_silently", 2, RT_LOG_WARN, 0, 0, 0, 1023,   2},
 /* abort the original (run last, unforked) */
 {"reject_null_format_handler",           1, RT_LOG_INFO,  0, 0, 1, 0,      2},
 {"reject_null_format_printed",           2, RT_LOG_WARN,  0, 0, 1, 0,      2},
 {NULL, 0, 0, 0, 0, 0, 0, 0}
};
