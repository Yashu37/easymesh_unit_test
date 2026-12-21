/*
 * TEST CASES / CONSTRUCTOR: construct_AsyncSubscribeRetrier_threadFunc
 *
 * AsyncSubscribeRetrier_threadFunc(data): the retrier worker. With the queue lock held it loops while gRetrier->isRunning: while DetermineNextSendTime says requests are due it unlocks and sends
 * them; then, if stopWhenIdle is set, the worker is running and nobody is stopping it (stopping == 0) and the queue is empty, it clears isRunning / stopWhenIdle, detaches itself and leaves;
 * otherwise it waits on condItemAdded (pthread_cond_timedwait until the next send time, formatted into the local tbuff[200] for the log). The lock is released on return.
 * Each row is one scenario run on a REAL pthread (scn, see the runner): worker not running, empty queue, one / three / two staggered due items, an item due in 300 ms, an item added while
 * the worker waits, a wake-up without change, stopWhenIdle with an empty queue / a future item / a due item / stopping set / a rescheduled item, the send stand-in that keeps the item.
 * Expected (CORRECT behaviour): the number of send rounds, the queue contents, isRunning / stopWhenIdle / stopping after the call, that the thread ends when it should (and only then), that
 * the queue mutex is free afterwards, that it ends within 5 s of isRunning = 0 + signal.
 * No array overflow in tbuff[200]: it only receives "HH:MM:SS.uuuuuu" (15 characters) of a time that is at most now + 61 s. IMPORTANT: none. Rows named crash_* abort the original (none so far).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, scenario} */
tf_case_t tf_suite[] = {
 {"ok_worker_not_running",                       1},
 {"ok_empty_queue_then_stop",                    2},
 {"ok_one_due_item",                             3},
 {"ok_three_due_items_one_send_round",           4},
 {"ok_item_due_in_300ms",                        5},
 {"ok_item_added_while_waiting",                 6},
 {"ok_stop_when_idle_empty_queue",               7},
 {"ok_stop_when_idle_future_item_keeps_running", 8},
 {"ok_stop_when_idle_ignored_while_stopping",    9},
 {"ok_stop_when_idle_after_due_item_sent",      10},
 {"ok_two_items_due_200ms_and_400ms",           11},
 {"ok_signal_without_change",                   12},
 {"ok_rescheduled_item_stays_queued",           13},
 {"ok_stop_when_idle_with_rescheduled_item",    14},
 {"ok_past_epoch_item_due",                     15},
 {"ok_item_far_future_waits",                   16},
 {"ok_item_added_then_stop_when_idle",          17},
 {"ok_stop_during_wait_no_item",                18},
 {NULL, 0}
};
