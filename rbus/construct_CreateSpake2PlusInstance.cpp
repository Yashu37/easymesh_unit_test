/*
 * TEST CASES / CONSTRUCTOR: construct_CreateSpake2PlusInstance
 *
 * CreateSpake2PlusInstance(opts, &ctx): reads the options of the rtMessage `opts` into six local char[256] buffers (client_id, server_id, auth_data, group_name, evpmd_name,
 * macfunc_name; defaults "client", "server", "Use SPAKE2+ latest version.", group / hash / hmac search names), decides client or server from spake2_is_server, then
 *  - server: spake2_verify_L and spake2_verify_w0 are required base64 strings (rtBase64_decode); missing or invalid -> EINVAL,
 *  - client: spake2_psk is required; missing -> EINVAL,
 * calls spake2plus_init(ctx, ids, lengths, group, hash, mac, role) (failure -> RT_FAIL), then spake2plus_load_L_w0 (server) or spake2plus_pwd_init (client) (failure -> RT_FAIL and the context is
 * freed), and returns RT_OK.
 * Inputs crossed (sp_case_t): role (absent / true / false / not a bool) x psk (absent / "secret" / empty / not a string) x verify_L and verify_w0 (absent / valid / bad length / empty / not a
 * string / bad characters / 48 bytes) x each of the six strings (absent / "val" / 255 / 256 / 300 characters / empty / not a string) x spake2plus_init and load / pwd results x opts NULL.
 * Expected (CORRECT behaviour): the return value (RT_OK, EINVAL for a missing / empty / invalid / non-string required parameter, RT_FAIL for a failed spake2plus call), the exact
 * arguments handed to spake2plus_* (ids with their lengths, group / hash / mac names, role, the psk, the decoded L and w0 bytes), the context freed exactly once when the second call
 * fails and never otherwise, NULL opts returns EINVAL. A value that does not fit a 256-byte buffer must NOT be silently cut: either the call is rejected or the full value reaches the
 * library; a string option that is not a string must not become the text "(null)".
 * (fixed copy: the crash_* rows are renamed reject_*: NULL opts, a non-string or empty verify_L / verify_w0 and a non-string psk return EINVAL)
 * No array overflow in the six char[256] buffers: snprintf(variable, sizeof(variable), ...) is bounded. IMPORTANT: none. Rows named crash_* abort the original: they run LAST and
 * UNFORKED. Crash causes: opts NULL (rtMessage_GetString reads message->json), spake2_psk / verify_L / verify_w0 that are not strings (rtMessage_GetString returns RT_OK with a NULL pointer, then
 * strlen(NULL)), and an empty verify_L / verify_w0 (rtBase64_decode reads in[in_size - 2] with in_size 0, an index of 4294967294).
 * spec_* rows are wrong behaviour that does not abort: a 256 / 300 character id or name is silently cut to 255 characters (a different id reaches the library), and a non-string id
 * becomes the text "(null)".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define IDS0 {0,0,0,0,0,0}
/* {name, role, psk, L, w0, id[6], rc_init, rc_second, null_opts} */
sp_case_t sp_suite[] = {
 {"ok_client_defaults",                      0, 1, 0, 0, IDS0, 0, 0, 0},
 {"ok_client_explicit_false",                2, 1, 0, 0, IDS0, 0, 0, 0},
 {"ok_client_role_not_a_bool",               3, 1, 0, 0, IDS0, 0, 0, 0},
 {"ok_client_psk_empty",                     0, 3, 0, 0, IDS0, 0, 0, 0},
 {"ok_client_psk_missing",                   0, 0, 0, 0, IDS0, 0, 0, 0},
 {"ok_client_all_ids_val",                   0, 1, 0, 0, {1,1,1,1,1,1}, 0, 0, 0},
 {"ok_client_id_255",                        0, 1, 0, 0, {2,0,0,0,0,0}, 0, 0, 0},
 {"ok_server_id_255",                        0, 1, 0, 0, {0,2,0,0,0,0}, 0, 0, 0},
 {"ok_auth_data_255",                        0, 1, 0, 0, {0,0,2,0,0,0}, 0, 0, 0},
 {"ok_group_255",                            0, 1, 0, 0, {0,0,0,2,0,0}, 0, 0, 0},
 {"ok_evpmd_255",                            0, 1, 0, 0, {0,0,0,0,2,0}, 0, 0, 0},
 {"ok_macfunc_255",                          0, 1, 0, 0, {0,0,0,0,0,2}, 0, 0, 0},
 {"ok_all_six_255",                          0, 1, 0, 0, {2,2,2,2,2,2}, 0, 0, 0},
 {"ok_client_id_empty",                      0, 1, 0, 0, {5,0,0,0,0,0}, 0, 0, 0},
 {"ok_all_ids_empty",                        0, 1, 0, 0, {5,5,5,5,5,5}, 0, 0, 0},
 {"ok_client_init_fails",                    0, 1, 0, 0, IDS0, 7, 0, 0},
 {"ok_client_pwd_init_fails",                0, 1, 0, 0, IDS0, 0, 9, 0},
 {"ok_server_valid",                         1, 0, 1, 1, IDS0, 0, 0, 0},
 {"ok_server_48_byte_values",                1, 0, 6, 6, IDS0, 0, 0, 0},
 {"ok_server_all_ids_val",                   1, 0, 1, 1, {1,1,1,1,1,1}, 0, 0, 0},
 {"ok_server_ignores_psk",                   1, 1, 1, 1, IDS0, 0, 0, 0},
 {"ok_server_L_missing",                     1, 0, 0, 1, IDS0, 0, 0, 0},
 {"ok_server_L_bad_length",                  1, 0, 2, 1, IDS0, 0, 0, 0},
 {"ok_server_L_bad_characters",              1, 0, 5, 1, IDS0, 0, 0, 0},
 {"ok_server_w0_missing",                    1, 0, 1, 0, IDS0, 0, 0, 0},
 {"ok_server_w0_bad_length",                 1, 0, 1, 2, IDS0, 0, 0, 0},
 {"ok_server_w0_bad_characters",             1, 0, 1, 5, IDS0, 0, 0, 0},
 {"ok_server_L_and_w0_missing",              1, 0, 0, 0, IDS0, 0, 0, 0},
 {"ok_server_init_fails",                    1, 0, 1, 1, IDS0, 7, 0, 0},
 {"ok_server_load_fails",                    1, 0, 1, 1, IDS0, 0, 9, 0},
 {"ok_server_L_only_with_invalid_w0",        1, 0, 6, 5, IDS0, 0, 0, 0},
 /* wrong behaviour that does not abort (stay failing) */
 {"spec_client_id_256_cut",                  0, 1, 0, 0, {3,0,0,0,0,0}, 0, 0, 0},
 {"spec_client_id_300_cut",                  0, 1, 0, 0, {4,0,0,0,0,0}, 0, 0, 0},
 {"spec_server_id_300_cut",                  0, 1, 0, 0, {0,4,0,0,0,0}, 0, 0, 0},
 {"spec_auth_data_300_cut",                  0, 1, 0, 0, {0,0,4,0,0,0}, 0, 0, 0},
 {"spec_group_name_300_cut",                 0, 1, 0, 0, {0,0,0,4,0,0}, 0, 0, 0},
 {"spec_evpmd_name_256_cut",                 0, 1, 0, 0, {0,0,0,0,3,0}, 0, 0, 0},
 {"spec_macfunc_name_300_cut",               0, 1, 0, 0, {0,0,0,0,0,4}, 0, 0, 0},
 {"spec_client_id_not_a_string_is_null_text",0, 1, 0, 0, {6,0,0,0,0,0}, 0, 0, 0},
 {"spec_group_name_not_a_string_is_null_text",0,1, 0, 0, {0,0,0,6,0,0}, 0, 0, 0},
 /* abort the original (run last, unforked) */
 {"reject_null_opts",                         0, 1, 0, 0, IDS0, 0, 0, 1},
 {"reject_client_psk_not_a_string",           0, 4, 0, 0, IDS0, 0, 0, 0},
 {"reject_server_L_not_a_string",             1, 0, 4, 1, IDS0, 0, 0, 0},
 {"reject_server_w0_not_a_string",           1, 0, 1, 4, IDS0, 0, 0, 0},
 {"reject_server_L_empty",                    1, 0, 3, 1, IDS0, 0, 0, 0},
 {"reject_server_w0_empty",                   1, 0, 1, 3, IDS0, 0, 0, 0},
 {NULL, 0, 0, 0, 0, IDS0, 0, 0, 0}
};
