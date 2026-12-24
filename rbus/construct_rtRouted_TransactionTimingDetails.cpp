/*
 * TEST CASES / CONSTRUCTOR: construct_rtRouted_TransactionTimingDetails (fixed copy: the crash_ rows are renamed reject_; the two spec_ rows now pass)
 *
 * rtRouted_TransactionTimingDetails(header) (rtrouted.c, #if MSG_ROUNDTRIP_TIME): logs the consumer (header->topic), the provider (header->reply_topic), the five timestamps T1..T5 converted from
 * nanoseconds since boot to a wall-clock "hh:mm:ss.uuuuuu" (rtTime_ToString into the local char time_buff[64], boot time = time(NULL) - uptime) and the total duration |T5 - T1| (negative sign when T5 < T1).
 * Rows: {name, tset, topic, reply, clock, nullhdr}: tset 1 typical, 2 all zero, 3 T5 < T1, 4 T5 == T1, 5 all UINT64_MAX, 6 T1 UINT64_MAX / T5 0, 7 nanosecond fields 999999999, 8 wall clock just before midnight;
 * topic / reply: 0 normal text, 1 empty, 2 255 characters, 3 256 non-NUL bytes (unterminated; the neighbouring header fields keep text so the %s runs on inside the struct), 4 unterminated and the WHOLE header
 * filled with non-NUL bytes (the %s runs off the end of the object); clock 0 up 100000 s / now 1.7e9, 1 uptime greater than the wall clock (negative boot time), 2 uptime 0; nullhdr 1 = NULL header.
 * The runner computes every expected line itself (own time-of-day arithmetic, strnlen-bounded strings) from the header it built and compares it with what the function logged.
 * Expected (CORRECT behaviour): 10 lines in the documented format; the consumer / provider lines never contain more than the 256 bytes of the array (an unterminated name is cut, nothing from the neighbouring
 * fields appears and nothing outside the header is read); NULL header logs nothing.
 * IMPORTANT: crash_ rows - string over-read: topic[256] / reply_topic[256] are printed with an unbounded %s.
 * crash_* rows abort the original (run last, unforked). spec_* rows: an unterminated topic is followed by reply_topic_length / reply_topic, so extra text is logged inside the struct (no abort); an unterminated
 * reply_topic is followed by 4 zero padding bytes before T1, so it prints exactly 256 bytes (ok_ row) - it only runs off the object when the padding and the T fields are non-NUL (crash_ row).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, tset, topic, reply, clock, nullhdr} */
tt_case_t tt_suite[] = {
 {"ok_typical_timestamps",                         1, 0, 0, 0, 0},
 {"ok_all_zero_timestamps",                        2, 0, 0, 0, 0},
 {"ok_total_duration_negative",                    3, 0, 0, 0, 0},
 {"ok_total_duration_zero",                        4, 0, 0, 0, 0},
 {"ok_max_timestamps",                             5, 0, 0, 0, 0},
 {"ok_t1_max_t5_zero_negative_duration",           6, 0, 0, 0, 0},
 {"ok_nanosecond_fields_999999999",                7, 0, 0, 0, 0},
 {"ok_wall_clock_before_midnight",                 8, 0, 0, 0, 0},
 {"ok_uptime_greater_than_wall_clock",             1, 0, 0, 1, 0},
 {"ok_uptime_zero",                                1, 0, 0, 2, 0},
 {"ok_max_timestamps_negative_boot_time",          5, 0, 0, 1, 0},
 {"ok_zero_timestamps_negative_boot_time",         2, 0, 0, 1, 0},
 {"ok_empty_topic_and_reply_topic",                1, 1, 1, 0, 0},
 {"ok_255_character_topic",                        1, 2, 0, 0, 0},
 {"ok_255_character_reply_topic",                  1, 0, 2, 0, 0},
 {"ok_255_character_topic_and_reply_topic",        1, 2, 2, 0, 0},
 {"ok_null_header_logs_nothing",                   1, 0, 0, 0, 1},
 {"ok_unterminated_reply_topic_zero_padding_prints_256_bytes", 1, 0, 3, 0, 0},   /* the 4 padding bytes before T1 are zero, so the %s stops right behind the array */
 /* unterminated topic: the %s runs on into reply_topic_length / reply_topic (inside the struct): wrong text, no abort */
 {"spec_unterminated_topic_prints_adjacent_fields",       1, 3, 0, 0, 0},
 {"spec_unterminated_topic_and_reply_topic",              1, 3, 3, 0, 0},
 /* the original aborts here (crash_unterminated_topic_whole_header_filled, crash_unterminated_reply_topic_whole_header_filled); the fixed copy prints the bounded name */
 {"reject_unterminated_topic_whole_header_filled",         1, 4, 0, 0, 0},
 {"reject_unterminated_reply_topic_whole_header_filled",   1, 0, 4, 0, 0},
 {NULL, 0, 0, 0, 0, 0}
};
