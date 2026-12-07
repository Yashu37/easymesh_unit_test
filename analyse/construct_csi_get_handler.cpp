/*
 * TEST CASES / CONSTRUCTOR: construct_csi_get_handler
 *
 * Stand-ins: an array queue of csi_data_t entries (malloc'ed), the raw_data_t output and the user data (poisonable buffers).  A session has a number, the
 * enabled flag, a client count (0..5 = CSI_CLIENT_PER_SESSION, the most the decoder accepts) and a base byte that makes its macs distinctive.
 * Inputs crossed: name NULL / "Device.WiFi.X_RDK_CSINumberOfEntries" / "Device.WiFi.X_RDK_CSI.<n>.<param>" with ClientMaclist, Enable, unknown and
 * long (199 / 250 character) parameters; index forms (0, 1, 2, 4 digits, 5 digits, negative, missing, no parameter); queue NULL / empty / one to three
 * sessions / NULL entries; 0 to 5 clients; the string copy malloc failing.
 * Expected (CORRECT behaviour, independent model in the runner): bus_error_invalid_input for a NULL name or an unknown / malformed name,
 * bus_error_general for a NULL queue or an unknown session, NumberOfEntries = queue_count (uint32), ClientMaclist = the macs as 12 lower-case hex digits
 * joined by ',' (string, raw_data_len = strlen + 1), Enable = the session flag (boolean), bus_error_out_of_resources when the copy cannot be allocated.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mcg.h"

char   mcg_tmp_slot[MCG_TMP_SZ + MCG_PAD];
char   mcg_mac_slot[MCG_MAC_SZ + MCG_PAD];
alignas(16) char mcg_pdata_buf[sizeof(raw_data_t) + MCG_PAD];
alignas(16) char mcg_udata_buf[sizeof(bus_user_data_t) + MCG_PAD];
queue_t mcg_queue;
csi_data_t *mcg_sess[MCG_MAXS];
int    mcg_queue_null, mcg_malloc_fail, mcg_allocs;

#define S0 {0,0,0,0,0}
#define NS -1
static const char LONG199[] = "Device.WiFi.X_RDK_CSI.1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/* name, name string, s[3]{present,num,enabled,nclients,base}, null_entry, queue_null, malloc_fail */
mcg_case_t mcg_suite[] = {
    { "name_null",               NULL,                                     {{1,1,1,2,1}, S0, S0}, NS, 0, 0 },
    { "queue_null",              "Device.WiFi.X_RDK_CSI.1.Enable",          {{1,1,1,2,1}, S0, S0}, NS, 1, 0 },
    { "queue_null_name_null",    NULL,                                     {S0, S0, S0}, NS, 1, 0 },
    { "entries_zero",            "Device.WiFi.X_RDK_CSINumberOfEntries",    {S0, S0, S0}, NS, 0, 0 },
    { "entries_one",             "Device.WiFi.X_RDK_CSINumberOfEntries",    {{1,1,1,2,1}, S0, S0}, NS, 0, 0 },
    { "entries_three",           "Device.WiFi.X_RDK_CSINumberOfEntries",    {{1,1,1,2,1}, {1,2,1,1,2}, {1,3,0,0,3}}, NS, 0, 0 },
    { "entries_with_null_entry", "Device.WiFi.X_RDK_CSINumberOfEntries",    {{1,1,1,2,1}, {1,2,1,1,2}, S0}, 0, 0, 0 },
    { "maclist_no_clients",      "Device.WiFi.X_RDK_CSI.1.ClientMaclist",   {{1,1,1,0,1}, S0, S0}, NS, 0, 0 },
    { "maclist_one_client",      "Device.WiFi.X_RDK_CSI.1.ClientMaclist",   {{1,1,1,1,1}, S0, S0}, NS, 0, 0 },
    { "maclist_two_clients",     "Device.WiFi.X_RDK_CSI.1.ClientMaclist",   {{1,1,1,2,1}, S0, S0}, NS, 0, 0 },
    { "maclist_three_clients",   "Device.WiFi.X_RDK_CSI.1.ClientMaclist",   {{1,1,1,3,1}, S0, S0}, NS, 0, 0 },
    { "maclist_four_clients",    "Device.WiFi.X_RDK_CSI.1.ClientMaclist",   {{1,1,1,4,1}, S0, S0}, NS, 0, 0 },
    { "maclist_five_clients",    "Device.WiFi.X_RDK_CSI.1.ClientMaclist",   {{1,1,1,5,1}, S0, S0}, NS, 0, 0 },
    { "maclist_second_session",  "Device.WiFi.X_RDK_CSI.2.ClientMaclist",   {{1,1,1,2,1}, {1,2,1,3,2}, S0}, NS, 0, 0 },
    { "maclist_third_session_5", "Device.WiFi.X_RDK_CSI.3.ClientMaclist",   {{1,1,1,2,1}, {1,2,1,3,2}, {1,3,1,5,9}}, NS, 0, 0 },
    { "maclist_malloc_fails",    "Device.WiFi.X_RDK_CSI.1.ClientMaclist",   {{1,1,1,2,1}, S0, S0}, NS, 0, 1 },
    { "maclist_null_entry_first","Device.WiFi.X_RDK_CSI.2.ClientMaclist",   {{1,1,1,2,1}, {1,2,1,2,2}, S0}, 0, 0, 0 },
    { "enable_true",             "Device.WiFi.X_RDK_CSI.1.Enable",          {{1,1,1,2,1}, S0, S0}, NS, 0, 0 },
    { "enable_false",            "Device.WiFi.X_RDK_CSI.1.Enable",          {{1,1,0,2,1}, S0, S0}, NS, 0, 0 },
    { "enable_session_zero",     "Device.WiFi.X_RDK_CSI.0.Enable",          {{1,0,1,0,1}, S0, S0}, NS, 0, 0 },
    { "enable_second_session",   "Device.WiFi.X_RDK_CSI.2.Enable",          {{1,1,1,2,1}, {1,2,0,1,2}, S0}, NS, 0, 0 },
    { "session_not_found",       "Device.WiFi.X_RDK_CSI.7.Enable",          {{1,1,1,2,1}, {1,2,0,1,2}, S0}, NS, 0, 0 },
    { "session_not_found_empty", "Device.WiFi.X_RDK_CSI.1.Enable",          {S0, S0, S0}, NS, 0, 0 },
    { "unknown_parameter",       "Device.WiFi.X_RDK_CSI.1.Foo",             {{1,1,1,2,1}, S0, S0}, NS, 0, 0 },
    { "parameter_lower_case",    "Device.WiFi.X_RDK_CSI.1.clientmaclist",   {{1,1,1,2,1}, S0, S0}, NS, 0, 0 },
    { "parameter_missing",       "Device.WiFi.X_RDK_CSI.1",                 {{1,1,1,2,1}, S0, S0}, NS, 0, 0 },
    { "parameter_empty",         "Device.WiFi.X_RDK_CSI.1.",                {{1,1,1,2,1}, S0, S0}, NS, 0, 0 },
    { "index_missing",           "Device.WiFi.X_RDK_CSI..Enable",           {{1,1,1,2,1}, S0, S0}, NS, 0, 0 },
    { "index_four_digits",       "Device.WiFi.X_RDK_CSI.1234.Enable",       {{1,1234,1,1,1}, S0, S0}, NS, 0, 0 },
    { "index_five_digits",       "Device.WiFi.X_RDK_CSI.12345.Enable",      {{1,1234,1,1,1}, S0, S0}, NS, 0, 0 },
    { "index_negative",          "Device.WiFi.X_RDK_CSI.-1.Enable",         {{1,1,1,2,1}, S0, S0}, NS, 0, 0 },
    { "parameter_199_chars",     LONG199,                                   {{1,1,1,2,1}, S0, S0}, NS, 0, 0 },
    { "wrong_prefix",            "Device.WiFi.X_RDK_CSX.1.Enable",          {{1,1,1,2,1}, S0, S0}, NS, 0, 0 },
    { "empty_name",              "",                                        {{1,1,1,2,1}, S0, S0}, NS, 0, 0 },
    { NULL, NULL, {S0, S0, S0}, 0, 0, 0 }
};

void construct_csi_get_handler_input(const mcg_case_t *tc)
{
    for (int i = 0; i < MCG_MAXS; i++) { free(mcg_sess[i]); mcg_sess[i] = NULL; }
    memset(&mcg_queue, 0, sizeof(mcg_queue));
    memset(mcg_pdata_buf, 0xEE, sizeof(mcg_pdata_buf));
    memset(mcg_udata_buf, 0, sizeof(mcg_udata_buf));
    mcg_queue_null = tc->queue_null; mcg_malloc_fail = tc->malloc_fail; mcg_allocs = 0;
    for (int i = 0; i < MCG_MAXS; i++) {
        if (!tc->s[i].present) continue;
        csi_data_t *c = (csi_data_t *)calloc(1, sizeof(csi_data_t));
        c->csi_session_num = tc->s[i].num; c->enabled = tc->s[i].enabled; c->csi_client_count = tc->s[i].nclients;
        for (int j = 0; j < tc->s[i].nclients; j++) {
            unsigned char m[6] = { (unsigned char)(0xA0 | j), (unsigned char)tc->s[i].base, 0x0B, 0xCD, 0xEF, (unsigned char)(0x10 + j) };
            memcpy(c->csi_client_list[j], m, 6);
        }
        mcg_sess[i] = c;
        mcg_queue.items[mcg_queue.n++] = (tc->null_entry == i) ? NULL : c;
    }
}
