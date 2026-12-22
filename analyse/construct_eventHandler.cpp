/*
 * TEST CASES / CONSTRUCTOR: construct_eventHandler
 *
 * Inputs crossed: event name valid for an existing / unknown / zero / large session, malformed (no prefix, empty, missing or non-numeric index), action subscribe / unsubscribe,
 * interval below / at / above the 100..30000 limits (incl. 0, negative, INT_MIN, INT_MAX), session already subscribed or not, and (last) NULL event name / NULL autoPublish.
 * Expected (CORRECT behaviour, independent model in the runner): *autoPublish is always cleared; a well-formed name selects its session; subscribe with an interval outside 100..30000 or on an
 * already subscribed session fails (bus_error_general, only the "Failed" log line, no interval/subscription call); a valid subscribe sets the interval then enables the subscription and succeeds
 * (a session that does not exist yet is created by the subscription, but the interval limits still apply); unsubscribe disables the subscription and succeeds; a name that does not contain a
 * session index (or has a non-positive index, or anything before / after the ".data" suffix) changes nothing and is not reported as success (bus_error_invalid_input).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "mev.h"

char mev_name[MEV_NAME];
alignas(16) char mev_auto_buf[16 + MEV_PAD];
csi_session_t *mev_sess[MEV_MAXS];
int  mev_ncalls; char mev_calls[8]; int mev_call_a[8], mev_call_b[8];
char mev_log[512];

#define NO {0,0,0}
#define N7 "Device.WiFi.X_RDK_CSI.7.data"
#define S7 {1,7,0}
#define S8 {1,8,1}
/* name, action, interval, auto_null, s[3]{present,num,subscribed} */
mev_case_t mev_suite[] = {
    { "sub_existing_min_100",        N7, 0, 100,   0, {S7, NO, NO} },
    { "sub_existing_max_30000",      N7, 0, 30000, 0, {S7, NO, NO} },
    { "sub_existing_mid_500",        N7, 0, 500,   0, {S7, NO, NO} },
    { "sub_existing_below_99",       N7, 0, 99,    0, {S7, NO, NO} },
    { "sub_existing_above_30001",    N7, 0, 30001, 0, {S7, NO, NO} },
    { "sub_existing_zero",           N7, 0, 0,     0, {S7, NO, NO} },
    { "sub_existing_negative",       N7, 0, -1,    0, {S7, NO, NO} },
    { "sub_existing_int_min",        N7, 0, INT_MIN, 0, {S7, NO, NO} },
    { "sub_existing_int_max",        N7, 0, INT_MAX, 0, {S7, NO, NO} },
    { "sub_already_subscribed",      "Device.WiFi.X_RDK_CSI.8.data", 0, 500, 0, {S7, S8, NO} },
    { "sub_already_subscribed_bad_interval", "Device.WiFi.X_RDK_CSI.8.data", 0, 5, 0, {S7, S8, NO} },
    { "sub_second_session_ok",       N7, 0, 1000,  0, {S8, S7, NO} },
    { "unsub_existing",              N7, 1, 500,   0, {S7, NO, NO} },
    { "unsub_subscribed",            "Device.WiFi.X_RDK_CSI.8.data", 1, 500, 0, {S7, S8, NO} },
    { "unsub_unknown_session",       "Device.WiFi.X_RDK_CSI.9.data", 1, 500, 0, {S7, NO, NO} },
    { "unsub_bad_interval_ignored",  N7, 1, -77,   0, {S7, NO, NO} },
    { "sub_unknown_session_ok",      "Device.WiFi.X_RDK_CSI.9.data", 0, 500, 0, {S7, NO, NO} },
    { "sub_unknown_empty_queue",     "Device.WiFi.X_RDK_CSI.1.data", 0, 500, 0, {NO, NO, NO} },
    { "sub_session_zero_rejected",   "Device.WiFi.X_RDK_CSI.0.data", 0, 500, 0, {NO, NO, NO} },
    { "sub_session_large",           "Device.WiFi.X_RDK_CSI.2147483647.data", 0, 500, 0, {NO, NO, NO} },
    { "sub_unknown_interval_low",    "Device.WiFi.X_RDK_CSI.9.data", 0, 5, 0, {S7, NO, NO} },
    { "sub_unknown_interval_high",   "Device.WiFi.X_RDK_CSI.9.data", 0, 99999, 0, {S7, NO, NO} },
    { "sub_unknown_interval_neg",    "Device.WiFi.X_RDK_CSI.9.data", 0, -5, 0, {S7, NO, NO} },
    { "name_no_prefix",              "foo",  0, 500, 0, {S7, NO, NO} },
    { "name_empty",                  "",     0, 500, 0, {S7, NO, NO} },
    { "name_index_missing",          "Device.WiFi.X_RDK_CSI..data", 0, 500, 0, {S7, NO, NO} },
    { "name_index_not_numeric",      "Device.WiFi.X_RDK_CSI.abc.data", 0, 500, 0, {S7, NO, NO} },
    { "unsub_malformed_name",        "foo",  1, 500, 0, {S7, NO, NO} },
    /* PR 1766 review: malformed names that still gave an assignment count of 1 */
    { "name_negative_index",         "Device.WiFi.X_RDK_CSI.-1.data", 0, 500, 0, {NO, NO, NO} },
    { "name_negative_index_unsub",   "Device.WiFi.X_RDK_CSI.-1.data", 1, 500, 0, {NO, NO, NO} },
    { "name_no_data_suffix",         "Device.WiFi.X_RDK_CSI.1",       0, 500, 0, {NO, NO, NO} },
    { "name_other_suffix",           "Device.WiFi.X_RDK_CSI.1.other", 0, 500, 0, {NO, NO, NO} },
    { "name_partial_suffix",         "Device.WiFi.X_RDK_CSI.1.dat",   0, 500, 0, {NO, NO, NO} },
    { "name_trailing_after_data",    "Device.WiFi.X_RDK_CSI.1.data.x", 0, 500, 0, {NO, NO, NO} },
    { "name_trailing_after_data_existing", "Device.WiFi.X_RDK_CSI.7.dataX", 0, 500, 0, {S7, NO, NO} },
    { "name_trailing_unsub",         "Device.WiFi.X_RDK_CSI.7.data.", 1, 500, 0, {S7, NO, NO} },
    { "name_index_zero_unsub",       "Device.WiFi.X_RDK_CSI.0.data",  1, 500, 0, {NO, NO, NO} },
    { "name_index_minus_zero",       "Device.WiFi.X_RDK_CSI.-0.data", 0, 500, 0, {NO, NO, NO} },
    { "name_only_prefix",            "Device.WiFi.X_RDK_CSI.",        0, 500, 0, {NO, NO, NO} },
    /* PR 1766 review 2: %d overflow wrapped an out-of-range index onto another session; sign / blank before the digits */
    { "name_index_wraps_to_1",       "Device.WiFi.X_RDK_CSI.4294967297.data", 0, 500, 0, {S7, NO, NO} },
    { "name_index_wraps_to_7",       "Device.WiFi.X_RDK_CSI.4294967303.data", 0, 500, 0, {S7, NO, NO} },
    { "name_index_wraps_to_7_unsub", "Device.WiFi.X_RDK_CSI.4294967303.data", 1, 500, 0, {S7, NO, NO} },
    { "name_index_int_max_plus_1",   "Device.WiFi.X_RDK_CSI.2147483648.data", 0, 500, 0, {NO, NO, NO} },
    { "name_index_20_digits",        "Device.WiFi.X_RDK_CSI.99999999999999999999.data", 0, 500, 0, {NO, NO, NO} },
    { "name_index_plus_sign",        "Device.WiFi.X_RDK_CSI.+7.data", 0, 500, 0, {S7, NO, NO} },
    { "name_index_leading_blank",    "Device.WiFi.X_RDK_CSI. 7.data", 0, 500, 0, {S7, NO, NO} },
    { "name_index_trailing_blank",   "Device.WiFi.X_RDK_CSI.7 .data", 0, 500, 0, {S7, NO, NO} },
    { "name_index_leading_zeros_ok", "Device.WiFi.X_RDK_CSI.007.data", 0, 500, 0, {S7, NO, NO} },
    { "name_index_int_max_ok",       "Device.WiFi.X_RDK_CSI.2147483647.data", 0, 500, 0, {NO, NO, NO} },
    /* inputs that crashed the original */
    { "rej_event_name_null",          NULL,   0, 500, 0, {S7, NO, NO} },
    { "rej_auto_publish_null",          N7,     0, 500, 1, {S7, NO, NO} },
    { NULL, NULL, 0, 0, 0, {NO, NO, NO} }
};

void construct_eventHandler_input(const mev_case_t *tc)
{
    for (int i = 0; i < MEV_MAXS; i++) { free(mev_sess[i]); mev_sess[i] = NULL; }
    for (int i = 0; i < MEV_MAXS; i++) {
        if (!tc->s[i].present) continue;
        csi_session_t *c = (csi_session_t *)calloc(1, sizeof(csi_session_t));
        c->csi_sess_number = tc->s[i].num; c->subscribed = tc->s[i].subscribed; c->csi_fd = -1; c->csi_time_interval = 100;
        mev_sess[i] = c;
    }
    memset(mev_name, 'Z', sizeof(mev_name)); mev_name[MEV_NAME - 1] = 0;
    if (tc->name) strcpy(mev_name, tc->name); else mev_name[0] = 0;
    memset(mev_auto_buf, 0, sizeof(mev_auto_buf)); mev_auto_buf[0] = 1;      /* autoPublish starts true */
    mev_ncalls = 0; memset(mev_calls, 0, sizeof(mev_calls)); mev_log[0] = 0;
}
