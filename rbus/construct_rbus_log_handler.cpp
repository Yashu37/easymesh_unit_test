/*
 * INPUT CONSTRUCTOR: construct_rbus_log_handler
 *
 * rbus_log_handler(level, file, line, threadId, message) is the rbuscli log callback: it drops messages below g_logLevel and prints
 * "<HH:MM:SS.uuuuuu> <level, width 5> <file>:<line> -- Thread-<id>: <message> \r\n" (rtTime_ToString into the local tbuff[50]).
 * Inputs crossed: every level, levels below / equal / above g_logLevel, out-of-range levels (-1, 5, 99), NULL / empty / 3000 char file, NULL /
 * empty / 5000 char message, messages holding printf conversions (%s %n %d), CR LF and 8-bit bytes, line 0 / negative / INT_MAX, thread 0 /
 * negative / INT_MAX.
 * Expected (CORRECT behaviour): the line above with the level name DEBUG / INFO / WARN / ERROR / FATAL, blank (5 spaces) for a level outside 0..4;
 * nothing at all when level < g_logLevel; the message printed as DATA (a "%n" in the message is not interpreted); a NULL file or message must
 * not crash (printed as "(null)").  tbuff[50] cannot overflow: the time text is at most 15 characters and does not depend on the arguments.
 * Rows with last = 1 break the original (crash): they run LAST.
 */
#include "common.h"

#define A10 "aaaaaaaaaa"
#define A100 A10 A10 A10 A10 A10 A10 A10 A10 A10 A10
#define A1000 A100 A100 A100 A100 A100 A100 A100 A100 A100 A100

/* name, level, file, line, thread, message, min_level (g_logLevel), last */
lg_case_t rbus_log_handler_suite[] = {
	{ "level_debug", 0, "f.c", 10, 1, "hello", 0, 0 },
	{ "level_info", 1, "f.c", 10, 1, "hello", 0, 0 },
	{ "level_warn", 2, "f.c", 10, 1, "hello", 0, 0 },
	{ "level_error", 3, "f.c", 10, 1, "hello", 0, 0 },
	{ "level_fatal", 4, "f.c", 10, 1, "hello", 0, 0 },
	{ "filter_debug_at_warn", 0, "f.c", 10, 1, "hello", 2, 0 },
	{ "filter_info_at_warn", 1, "f.c", 10, 1, "hello", 2, 0 },
	{ "equal_warn_at_warn", 2, "f.c", 10, 1, "hello", 2, 0 },
	{ "above_error_at_warn", 3, "f.c", 10, 1, "hello", 2, 0 },
	{ "filter_error_at_fatal", 3, "f.c", 10, 1, "hello", 4, 0 },
	{ "equal_fatal_at_fatal", 4, "f.c", 10, 1, "hello", 4, 0 },
	{ "level_minus1_filtered", -1, "f.c", 10, 1, "hello", 0, 0 },
	{ "level_5_out_of_range", 5, "f.c", 10, 1, "hello", 0, 0 },
	{ "level_99_out_of_range", 99, "f.c", 10, 1, "hello", 0, 0 },
	{ "level_5_filtered_by_fatal", 5, "f.c", 10, 1, "hello", 4, 0 },
	{ "file_empty", 2, "", 10, 1, "hello", 0, 0 },
	{ "file_path", 2, "src/rbus/rbus_value.c", 225, 7, "hello", 0, 0 },
	{ "file_3000", 2, A1000 A1000 A1000, 10, 1, "hello", 0, 0 },
	{ "msg_empty", 2, "f.c", 10, 1, "", 0, 0 },
	{ "msg_5000", 2, "f.c", 10, 1, A1000 A1000 A1000 A1000 A1000, 0, 0 },
	{ "msg_percent_s", 2, "f.c", 10, 1, "%s %s %s", 0, 0 },
	{ "msg_percent_n", 2, "f.c", 10, 1, "abc%n%d%x", 0, 0 },
	{ "msg_crlf", 2, "f.c", 10, 1, "line1\r\nline2\n", 0, 0 },
	{ "msg_high_bytes", 2, "f.c", 10, 1, "\xE2\x9C\x93 \xFF\xFE ok", 0, 0 },
	{ "line_0", 2, "f.c", 0, 1, "hello", 0, 0 },
	{ "line_negative", 2, "f.c", -5, 1, "hello", 0, 0 },
	{ "line_intmax", 2, "f.c", 2147483647, 1, "hello", 0, 0 },
	{ "line_intmin", 2, "f.c", (-2147483647 - 1), 1, "hello", 0, 0 },
	{ "thread_0", 2, "f.c", 10, 0, "hello", 0, 0 },
	{ "thread_negative", 2, "f.c", 10, -1, "hello", 0, 0 },
	{ "thread_intmax", 2, "f.c", 10, 2147483647, "hello", 0, 0 },
	{ "crash_file_null", 2, NULL, 10, 1, "hello", 0, 1 },
	{ "crash_msg_null", 2, "f.c", 10, 1, NULL, 0, 1 },
	{ "crash_file_and_msg_null", 2, NULL, 10, 1, NULL, 0, 1 },
	{ NULL }
};
