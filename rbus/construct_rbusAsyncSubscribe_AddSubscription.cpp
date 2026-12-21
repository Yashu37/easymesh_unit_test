/*
 * TEST CASES / CONSTRUCTOR: construct_rbusAsyncSubscribe_AddSubscription
 *
 * rbusAsyncSubscribe_AddSubscription(subscription, payload): NULL subscription returns. Otherwise it initialises the retrier once, allocates a queue item that remembers the
 * subscription, its handle and the payload (retained), with nextWaitTime 0, inFlight 0, cancelled 0 and startTime == nextRetryTime == now (the first attempt is due at once), logs
 * "<eventName> <time>" (time formatted into the local tbuff[50]), appends the item to the queue and starts the worker thread if it is not running and nobody is stopping it, then wakes the
 * worker.
 * Each row is one scenario (scn, see the runner): NULL subscription, one subscription (every item field checked), two, the same subscription twice, NULL payload, NULL eventName, a 4000
 * character eventName, NULL handle, worker already running, worker being stopped, the worker woken on a second add, 50 adds in a row, 8 threads adding 250 subscriptions each.
 * Expected (CORRECT behaviour): the queue holds one item per call in order with the fields above, the payload reference count grows by one per add, exactly one worker is started
 * (and none while stopping), a second add wakes the worker, concurrent adds lose nothing, and nothing is read or written outside the objects (ROD_GUARD poison behind the runner objects).
 * No array overflow in tbuff[50]: it only receives "HH:MM:SS.uuuuuu" (15 characters). IMPORTANT: none. Rows named crash_* abort the original (none so far).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, scenario} */
ad_case_t ad_suite[] = {
 {"ok_null_subscription",                  1},
 {"ok_one_subscription_all_fields",        2},
 {"ok_two_subscriptions_in_order",         3},
 {"ok_same_subscription_twice",            4},
 {"ok_null_payload",                       5},
 {"ok_null_event_name",                    6},
 {"ok_event_name_4000_chars",              7},
 {"ok_null_handle",                        8},
 {"ok_worker_already_running",             9},
 {"ok_worker_being_stopped",              10},
 {"ok_second_add_wakes_worker",           11},
 {"ok_fifty_adds",                        12},
 {"ok_eight_threads_250_adds_each",         13},
 {"ok_empty_event_name",                  14},
 {"ok_null_subscription_then_valid",      15},
 {NULL, 0}
};
