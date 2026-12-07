/*
 * TEST CASES / CONSTRUCTOR: construct_csi_set_handler
 *
 * Stand-ins: the motion app's csi data queue (an array queue of malloc'ed csi_data_t, session number / enabled flag / client count / mac base; macs are {0xAA, base, 0, 0, 0, index}),
 * the event name and the ClientMaclist string in caller-owned buffers (poisoned after their NULs by the runner), the raw_data_t and user data stand-ins.
 * Inputs crossed: name NULL / malformed (no prefix, no parameter, missing or 5-digit index), motion queue missing, session absent from a populated or empty queue, ClientMaclist with a
 * wrong data type / NULL string / empty string / 1 to 5 MACs (colon and plain forms, trailing comma) / unchanged list, a list that pushes the number of distinct clients of the enabled
 * sessions over MAX_NUM_CSI_CLIENTS (5) or not (shared clients, disabled sessions ignored), Enable with a wrong data type / on / off / unchanged and the same distinct-client limit, and
 * ClientMaclist strings of 6, 7 and 10 MACs (the rej_ml_* cases crashed the original; the unknown_session_* cases failed it).
 * Expected (CORRECT behaviour, independent model in the runner): invalid_input for a NULL name / malformed name / wrong data type / NULL string, general for a missing queue, an unknown
 * session, a list of more than 5 MACs and an over-limit client count; otherwise success, the session in the pushed copy carries the new list / count / enable flag and the push happens
 * only when something changed; the motion queue itself is never modified; nothing is written outside l_client_list[5] / csi_client_list[5] / unique_mac_list[5].
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mcx.h"

char   mcx_name[MCX_NBUF];
char   mcx_str[MCX_NBUF];
alignas(16) char mcx_pdata_buf[sizeof(raw_data_t) + MCX_PAD];
alignas(16) char mcx_udata_buf[sizeof(bus_user_data_t) + MCX_PAD];
queue_t mcx_motion_queue;
csi_data_t *mcx_motion[MCX_MAXS];
int  mcx_mq_null, mcx_pushes, mcx_push_n, mcx_destroys, mcx_creates;
csi_data_t mcx_push_snap[16];

#define NO {0,0,0,0,0}
#define SS(num,en,n,base) {1,num,en,n,base}
#define NAME_ML(n) "Device.WiFi.X_RDK_CSI." #n ".ClientMaclist"
#define NAME_EN(n) "Device.WiFi.X_RDK_CSI." #n ".Enable"
#define M1 "aa:bb:cc:dd:ee:01"
#define M2 "aa:bb:cc:dd:ee:02"
#define M3 "aabbccddee03"
#define M4 "aa:bb:cc:dd:ee:04"
#define M5 "aa:bb:cc:dd:ee:05"
#define M6 "aa:bb:cc:dd:ee:06"
#define S7_0 "aa:07:00:00:00:00"
#define S7_1 "aa:07:00:00:00:01"
#define S7_2 "aa:07:00:00:00:02"
/* name, event name, ptype (0 string 1 bool 2 uint32), pstr, pbool, s[3]{present,num,enabled,nclients,base}, mq_null */
mcx_case_t mcx_suite[] = {
    { "name_null",                 NULL,                         0, M1, 0, {SS(1,0,1,1), NO, NO}, 0 },
    { "motion_queue_null",         NAME_ML(1),                   0, M1, 0, {SS(1,0,1,1), NO, NO}, 1 },
    { "name_no_prefix",            "Foo.1.ClientMaclist",        0, M1, 0, {SS(1,0,1,1), NO, NO}, 0 },
    { "name_no_parameter",         "Device.WiFi.X_RDK_CSI.1",    0, M1, 0, {SS(1,0,1,1), NO, NO}, 0 },
    { "name_index_missing",        "Device.WiFi.X_RDK_CSI..Enable", 1, NULL, 1, {SS(1,0,1,1), NO, NO}, 0 },
    { "name_index_five_digits",    "Device.WiFi.X_RDK_CSI.12345.Enable", 1, NULL, 1, {SS(1,0,1,1), NO, NO}, 0 },
    { "ml_wrong_type_bool",        NAME_ML(1),                   1, NULL, 1, {SS(1,0,1,1), NO, NO}, 0 },
    { "ml_null_string",            NAME_ML(1),                   0, NULL, 0, {SS(1,0,1,1), NO, NO}, 0 },
    { "ml_set_one",                NAME_ML(1),                   0, M1, 0, {SS(1,0,0,1), NO, NO}, 0 },
    { "ml_set_two",                NAME_ML(1),                   0, M1 "," M2, 0, {SS(1,0,0,1), NO, NO}, 0 },
    { "ml_set_five_max",           NAME_ML(1),                   0, M1 "," M2 "," M3 "," M4 "," M5, 0, {SS(1,0,0,1), NO, NO}, 0 },
    { "ml_same_as_current",        NAME_ML(1),                   0, S7_0 "," S7_1, 0, {SS(1,0,2,7), NO, NO}, 0 },
    { "ml_empty_clears_old",       NAME_ML(1),                   0, "", 0, {SS(1,0,2,7), NO, NO}, 0 },
    { "ml_empty_old_empty",        NAME_ML(1),                   0, "", 0, {SS(1,0,0,7), NO, NO}, 0 },
    { "ml_replace_two_by_three",   NAME_ML(1),                   0, M1 "," M2 "," M3, 0, {SS(1,0,2,7), NO, NO}, 0 },
    { "ml_trailing_comma",         NAME_ML(1),                   0, M1 ",", 0, {SS(1,0,0,1), NO, NO}, 0 },
    { "ml_second_session",         NAME_ML(2),                   0, M1 "," M2, 0, {SS(1,0,1,1), SS(2,0,1,2), NO}, 0 },
    { "ml_enabled_shared_ok",      NAME_ML(1),                   0, S7_0 "," S7_1 "," S7_2, 0, {SS(1,1,1,1), SS(2,1,3,7), NO}, 0 },
    { "ml_enabled_over_limit",     NAME_ML(1),                   0, M1 "," M2 "," M3, 0, {SS(1,1,1,1), SS(2,1,3,7), NO}, 0 },
    { "ml_enabled_five_vs_five",   NAME_ML(1),                   0, S7_0 "," S7_1 "," S7_2 ",aa:07:00:00:00:03,aa:07:00:00:00:04", 0, {SS(1,1,1,1), SS(2,1,5,7), NO}, 0 },
    { "ml_disabled_not_counted",   NAME_ML(1),                   0, M1 "," M2 "," M3 "," M4 "," M5, 0, {SS(1,0,1,1), SS(2,1,5,7), NO}, 0 },
    { "ml_other_disabled_ignored", NAME_ML(1),                   0, M1 "," M2 "," M3, 0, {SS(1,1,1,1), SS(2,0,5,7), NO}, 0 },
    { "en_wrong_type_string",      NAME_EN(1),                   0, "1", 0, {SS(1,0,1,1), NO, NO}, 0 },
    { "en_wrong_type_uint32",      NAME_EN(1),                   2, NULL, 0, {SS(1,0,1,1), NO, NO}, 0 },
    { "en_on_from_off",            NAME_EN(1),                   1, NULL, 1, {SS(1,0,2,1), NO, NO}, 0 },
    { "en_off_from_on",            NAME_EN(1),                   1, NULL, 0, {SS(1,1,2,1), NO, NO}, 0 },
    { "en_on_unchanged",           NAME_EN(1),                   1, NULL, 1, {SS(1,1,2,1), NO, NO}, 0 },
    { "en_off_unchanged",          NAME_EN(1),                   1, NULL, 0, {SS(1,0,2,1), NO, NO}, 0 },
    { "en_on_over_limit",          NAME_EN(1),                   1, NULL, 1, {SS(1,0,3,1), SS(2,1,3,7), NO}, 0 },
    { "en_on_shared_ok",           NAME_EN(1),                   1, NULL, 1, {SS(1,0,3,7), SS(2,1,3,7), NO}, 0 },
    { "en_on_other_disabled",      NAME_EN(1),                   1, NULL, 1, {SS(1,0,3,1), SS(2,0,5,7), NO}, 0 },
    { "en_on_second_session",      NAME_EN(2),                   1, NULL, 1, {SS(1,0,1,1), SS(2,0,2,2), NO}, 0 },
    { "en_off_never_limited",      NAME_EN(1),                   1, NULL, 0, {SS(1,1,5,1), SS(2,1,5,7), NO}, 0 },
    { "unknown_session_enable",    NAME_EN(9),                   1, NULL, 1, {SS(1,0,1,1), SS(2,0,1,2), NO}, 0 },
    { "unknown_session_maclist",   NAME_ML(9),                   0, M1 "," M2, 0, {SS(1,0,1,1), SS(2,0,1,2), NO}, 0 },
    { "unknown_session_empty_q",   NAME_EN(1),                   1, NULL, 1, {NO, NO, NO}, 0 },
    /* inputs that crashed the original (the 6th MAC was written to l_client_list[5] before the "client list is big" check) */
    { "rej_ml_six_macs",               NAME_ML(1),                   0, M1 "," M2 "," M3 "," M4 "," M5 "," M6, 0, {SS(1,0,0,1), NO, NO}, 0 },
    { "rej_ml_seven_macs",             NAME_ML(1),                   0, M1 "," M2 "," M3 "," M4 "," M5 "," M6 "," M1, 0, {SS(1,0,0,1), NO, NO}, 0 },
    { "rej_ml_ten_macs",               NAME_ML(1),                   0, M1 "," M2 "," M3 "," M4 "," M5 "," M6 "," M1 "," M2 "," M3 "," M4, 0, {SS(1,0,0,1), NO, NO}, 0 },
    { NULL, NULL, 0, NULL, 0, {NO, NO, NO}, 0 }
};

void construct_csi_set_handler_input(const mcx_case_t *tc)
{
    for (int i = 0; i < MCX_MAXS; i++) { free(mcx_motion[i]); mcx_motion[i] = NULL; }
    memset(&mcx_motion_queue, 0, sizeof(mcx_motion_queue));
    for (int i = 0; i < MCX_MAXS; i++) {
        if (!tc->s[i].present) continue;
        csi_data_t *c = (csi_data_t *)calloc(1, sizeof(csi_data_t));
        c->csi_session_num = tc->s[i].num; c->enabled = tc->s[i].enabled; c->csi_client_count = tc->s[i].nclients;
        for (int j = 0; j < tc->s[i].nclients; j++) {
            unsigned char m[6] = { 0xAA, (unsigned char)tc->s[i].base, 0, 0, 0, (unsigned char)j };
            memcpy(c->csi_client_list[j], m, 6);
        }
        mcx_motion[i] = c;
        mcx_motion_queue.items[mcx_motion_queue.n++] = c;
    }
    mcx_mq_null = tc->mq_null;
    memset(mcx_name, 'Z', sizeof(mcx_name)); memset(mcx_str, 'Z', sizeof(mcx_str));
    mcx_name[MCX_NBUF - 1] = '\0'; mcx_str[MCX_NBUF - 1] = '\0';
    if (tc->name) strcpy(mcx_name, tc->name); else mcx_name[0] = '\0';
    if (tc->pstr) strcpy(mcx_str, tc->pstr); else mcx_str[0] = '\0';
    raw_data_t *p = (raw_data_t *)mcx_pdata_buf;
    memset(mcx_pdata_buf, 0, sizeof(mcx_pdata_buf));
    p->data_type = tc->ptype == 0 ? bus_data_type_string : tc->ptype == 1 ? bus_data_type_boolean : bus_data_type_uint32;
    if (tc->ptype == 0) p->raw_data.bytes = tc->pstr ? (void *)mcx_str : NULL;
    else if (tc->ptype == 1) p->raw_data.b = tc->pbool;
    memset(mcx_udata_buf, 0, sizeof(mcx_udata_buf));
    mcx_pushes = mcx_push_n = mcx_destroys = mcx_creates = 0;
    memset(mcx_push_snap, 0, sizeof(mcx_push_snap));
}
