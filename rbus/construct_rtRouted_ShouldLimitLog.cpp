/*
 * TEST CASES / CONSTRUCTOR: construct_rtRouted_ShouldLimitLog
 *
 * rtRouted_ShouldLimitLog(exp): remembers the LAST duplicate-registration expression and the time it was logged (function statics: char storedTopicExp[128], rtTime_t storedTime). The same
 * expression again within 60000 ms returns false (do not log); at or after 60000 ms it returns true and restarts the window; a different expression is stored (snprintf of 127 bytes) and returns true.
 * Each row is a sequence of up to 8 calls, each preceded by a clock advance (fake clock, ms). Every row starts with a priming call of a unique expression ("reset-<n>") so the statics are in a known
 * state, except the first row, which is the very first call of the process (stored "" / time 0).
 * Rows: new expression, repeat within the window, 59999 / 60000 / 61000 ms, alternating expressions, the window restarting on a logged repeat, repeats that do not extend the window, "" (empty),
 * expressions of 126, 127, 128 and 300 characters (the 127+ ones repeated), a clock that goes backwards, a gap of 24.8 days (int overflow of rtTime_Elapsed), and (last) a NULL expression.
 * (fixed copy: the crash_ rows are renamed reject_ - a NULL expression returns true, i.e. the line is logged, and changes nothing)
 * Expected (CORRECT behaviour, independent model in the runner): identical expressions are suppressed for 60 s whatever their length; the model keeps the whole expression and the logged time.
 * IMPORTANT: none - storedTopicExp[128] is written by snprintf with size 127 (bounded) and compared with strncmp(.., 128). crash_* rows abort the original (run last, unforked): a NULL expression goes
 * straight to strncmp. spec_* rows are wrong behaviour that does not abort: (1) the stored copy is cut to 126 characters (snprintf size LEN - 1 leaves room for 126), so an expression of 127 or more
 * characters never equals its stored copy and is logged on EVERY call (the rate limit does not apply); (2) rtTime_Elapsed returns an int of milliseconds that overflows for a gap of more than ~24.8 days
 * (and for the very first call, stored time 0), so a long-running router can wrongly suppress or log.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define A 0
#define B 1
#define E 2
#define L126 3
#define L127 4
#define L128 5
#define L300 6
#define L300b 7
#define NUL 9
/* {name, no_reset, nsteps, {{id, adv_ms}, ...}} */
sl_case_t sl_suite[] = {
 {"ok_first_call_empty_expression",         1, 1, {{E,0}}},
 {"ok_new_expression_is_logged",            0, 1, {{A,0}}},
 {"ok_same_expression_within_window",       0, 2, {{A,0},{A,1000}}},
 {"ok_same_expression_just_before_60s",     0, 2, {{A,0},{A,59999}}},
 {"ok_same_expression_at_60s",              0, 2, {{A,0},{A,60000}}},
 {"ok_same_expression_after_61s_then_limited", 0, 3, {{A,0},{A,61000},{A,1000}}},
 {"ok_alternating_expressions_always_logged", 0, 4, {{A,0},{B,10},{A,10},{B,10}}},
 {"ok_window_restarts_when_logged",         0, 4, {{A,0},{A,60000},{A,59999},{A,1}}},
 {"ok_suppressed_calls_do_not_extend_window", 0, 3, {{A,0},{A,30000},{A,30000}}},
 {"ok_empty_expression_after_other",        0, 3, {{A,0},{E,0},{E,1}}},
 {"ok_same_expression_many_calls",          0, 6, {{A,0},{A,1},{A,1},{A,1},{A,1},{A,1}}},
 {"ok_expression_126_chars_limited",        0, 2, {{L126,0},{L126,10}}},
 {"ok_expression_126_chars_logged_again_after_60s", 0, 2, {{L126,0},{L126,60000}}},
 {"ok_clock_goes_backwards_suppressed",     0, 2, {{A,0},{A,-5000}}},
 {"ok_gap_of_one_hour",                     0, 2, {{A,0},{A,3600000}}},
 {"ok_gap_of_one_day",                      0, 2, {{A,0},{A,86400000}}},
 /* wrong behaviour that does not abort (stay failing) */
 {"spec_expression_127_chars_never_limited", 0, 2, {{L127,0},{L127,10}}},
 {"spec_expression_128_chars_never_limited", 0, 2, {{L128,0},{L128,10}}},
 {"spec_expression_300_chars_never_limited", 0, 3, {{L300,0},{L300,10},{L300,10}}},
 {"spec_expression_300_chars_other_tail_never_limited", 0, 2, {{L300b,0},{L300b,10}}},
 {"spec_gap_over_24_days_overflows_elapsed", 0, 2, {{A,0},{A,2200000000LL}}},
 /* abort the original (run last, unforked) */
 {"reject_null_expression",                  0, 1, {{NUL,0}}},
 {"reject_null_expression_after_valid",      0, 2, {{A,0},{NUL,10}}},
 {NULL, 0, 0, {{0,0}}}
};
