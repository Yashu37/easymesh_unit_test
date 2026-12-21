/*
 * HANDLER: CreateSpake2PlusInstance (fixes 1-3 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rtmessage/rtCipher.c:54 (static there, under #ifdef WITH_SPAKE2, made extern "C"),
 * together with the APPLY_STRING_OPTION macro of rtCipher.c:38.
 * Local arrays: char client_id[256], server_id[256], auth_data[256], group_name[256], evpmd_name[256], macfunc_name[256], each filled by snprintf(variable, sizeof(variable), "%s", ...).
 * WITH_SPAKE2 is OFF in the default build and the libexchanger spake2plus library is not installed, so spake2plus.h is replaced by stand-ins (below): SPAKE2PLUS, SPAKE2PLUS_OK /
 * _CLIENT / _SERVER, the default search names (values in common.h: SP_GROUP_DEF ...), and spake2plus_init / _load_L_w0 / _pwd_init / _free, which record their arguments (sp_*) and return the
 * result the case asks for. The real ones are not instrumented anyway; what is tested is the code of CreateSpake2PlusInstance. rtMessage_*, rtBase64_decode, rtErrorFromErrno are the
 * real ones from librtMessage. rtLog_Error / rtLog_Debug are variadic no-op functions (arguments evaluated, as the real logger's are).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <stdint.h>
#include <stdbool.h>
#include "common.h"
#include <rtMessage.h>
#include <rtError.h>
#include <rtBase64.h>

#define RT_CIPHER_SPAKE2_PSK          "spake2_psk"
#define RT_CIPHER_SPAKE2_VERIFY_L     "spake2_verify_L"
#define RT_CIPHER_SPAKE2_VERIFY_W0    "spake2_verify_w0"
#define RT_CIPHER_SPAKE2_IS_SERVER    "spake2_is_server"
#define RT_CIPHER_SPAKE2_CLIENT_ID    "spake2_client_id"
#define RT_CIPHER_SPAKE2_SERVER_ID    "spake2_server_id"
#define RT_CIPHER_SPAKE2_AUTH_DATA    "spake2_auth_data"
#define RT_CIPHER_SPAKE2_GROUP_NAME   "spake2_group_name"
#define RT_CIPHER_SPAKE2_EVPMD_NAME   "spake2_evpmd_name"
#define RT_CIPHER_SPAKE2_MACFUNC_NAME "spake2_macfunc_name"

#undef rtLog_Error
#undef rtLog_Debug
static void harness_log(const char* format, ...) { (void)format; }
#define rtLog_Error(...) harness_log(__VA_ARGS__)
#define rtLog_Debug(...) harness_log(__VA_ARGS__)

/* ---- stand-ins for spake2plus.h / libspake2plus ---- */
#define SPAKE2PLUS_OK 0
#define SPAKE2PLUS_CLIENT 1
#define SPAKE2PLUS_SERVER 2
#define SPAKE2PLUS_GROUP_P256_SEARCH_NAME SP_GROUP_DEF
#define SPAKE2PLUS_HASH_SHA256_SEARCH_NAME SP_HASH_DEF
#define SPAKE2PLUS_HMAC_SEARCH_NAME SP_HMAC_DEF
int sp_init_calls = 0, sp_load_calls = 0, sp_pwd_calls = 0, sp_free_calls = 0, sp_rc_init = 0, sp_rc_second = 0;
sp_init_rec_t sp_init_rec; std::string sp_load_L, sp_load_w0, sp_pwd;
static int spake2plus_init(SPAKE2PLUS** ctx, const char* client_id, size_t client_id_len, const char* server_id, size_t server_id_len, const char* auth_data, size_t auth_data_len,
                           const char* group, const char* evpmd, const char* macfunc, int client_server)
{
    sp_init_calls++;
    sp_init_rec.client.assign(client_id, client_id_len); sp_init_rec.server.assign(server_id, server_id_len); sp_init_rec.auth.assign(auth_data, auth_data_len);
    sp_init_rec.clen = client_id_len; sp_init_rec.slen = server_id_len; sp_init_rec.alen = auth_data_len;
    sp_init_rec.group = group; sp_init_rec.evp = evpmd; sp_init_rec.mac = macfunc; sp_init_rec.cs = client_server;
    if(sp_rc_init != 0) return sp_rc_init;
    *ctx = (SPAKE2PLUS*)calloc(1, sizeof(SPAKE2PLUS));
    (*ctx)->client_server = client_server;
    return SPAKE2PLUS_OK;
}
static int spake2plus_load_L_w0(SPAKE2PLUS* ctx, uint8_t* L, size_t L_len, uint8_t* w0, size_t w0_len)
{ (void)ctx; sp_load_calls++; sp_load_L.assign((const char*)L, L_len); sp_load_w0.assign((const char*)w0, w0_len); return sp_rc_second; }
static int spake2plus_pwd_init(SPAKE2PLUS* ctx, char* pwd, size_t pwd_len)
{ (void)ctx; sp_pwd_calls++; sp_pwd.assign(pwd, pwd_len); return sp_rc_second; }
static void spake2plus_free(SPAKE2PLUS* ctx) { sp_free_calls++; free(ctx); }

#define APPLY_STRING_OPTION(message, option, variable, default)\
  {\
    const char* sVal;\
    if (rtMessage_GetString(message, option, &sVal) == RT_OK)\
      snprintf(variable, sizeof(variable), "%s", sVal);\
    else\
      snprintf(variable, sizeof(variable), "%s", default);\
  }

/* --- copied verbatim from rtCipher.c:54 --- */
extern "C" rtError
CreateSpake2PlusInstance(rtMessage const opts, SPAKE2PLUS** spake2_ctx)
{
  // https://tools.ietf.org/id/draft-irtf-cfrg-spake2-10.html
  #define OPT_STR_MAX_LEN 256

  int             ret;
  char const*     psk = NULL;
  char const*     verify_L_str;
  uint8_t const*  verify_L = NULL;
  size_t          verify_L_len = 0;
  char const*     verify_w0_str;
  uint8_t const*  verify_w0 = NULL;
  size_t          verify_w0_len = 0;
  char            client_id[OPT_STR_MAX_LEN];
  char            server_id[OPT_STR_MAX_LEN];
  char            auth_data[OPT_STR_MAX_LEN];
  char            group_name[OPT_STR_MAX_LEN];
  char            evpmd_name[OPT_STR_MAX_LEN];
  char            macfunc_name[OPT_STR_MAX_LEN];
  int             client_or_server;
  bool            is_server;

  /* start fix 1 */
  if(!opts)
    return rtErrorFromErrno(EINVAL);
  /* end fix 1 */

  APPLY_STRING_OPTION(opts, RT_CIPHER_SPAKE2_CLIENT_ID,     client_id,    "client");
  APPLY_STRING_OPTION(opts, RT_CIPHER_SPAKE2_SERVER_ID,     server_id,    "server");
  APPLY_STRING_OPTION(opts, RT_CIPHER_SPAKE2_AUTH_DATA,     auth_data,    "Use SPAKE2+ latest version.");
  APPLY_STRING_OPTION(opts, RT_CIPHER_SPAKE2_GROUP_NAME,    group_name,   SPAKE2PLUS_GROUP_P256_SEARCH_NAME);
  APPLY_STRING_OPTION(opts, RT_CIPHER_SPAKE2_EVPMD_NAME,    evpmd_name,   SPAKE2PLUS_HASH_SHA256_SEARCH_NAME);
  APPLY_STRING_OPTION(opts, RT_CIPHER_SPAKE2_MACFUNC_NAME,  macfunc_name, SPAKE2PLUS_HMAC_SEARCH_NAME);

  is_server = false;
  if (rtMessage_GetBool(opts, RT_CIPHER_SPAKE2_IS_SERVER, &is_server) == RT_OK && is_server)
    client_or_server = SPAKE2PLUS_SERVER;
  else
    client_or_server = SPAKE2PLUS_CLIENT;

  // psk is a required parameter
  if (is_server)
  {
    if(rtMessage_GetString(opts, RT_CIPHER_SPAKE2_VERIFY_L, &verify_L_str) != RT_OK)
    {
      rtLog_Error("Failed to intiailize spake2+.  %s parameter is required but not found.", RT_CIPHER_SPAKE2_VERIFY_L);
      return rtErrorFromErrno(EINVAL);
    }
    /* start fix 2 */
    if(!verify_L_str || verify_L_str[0] == '\0')   /* not a string (NULL) or empty: rtBase64_decode would read in[in_size - 2] with in_size 0 */
    {
      rtLog_Error("Failed to intiailize spake2+.  %s parameter is not a non-empty string.", RT_CIPHER_SPAKE2_VERIFY_L);
      return rtErrorFromErrno(EINVAL);
    }
    /* end fix 2 */
    if(rtBase64_decode((unsigned char const*)verify_L_str, (const unsigned int)strlen(verify_L_str), 
                       (void**)&verify_L, (unsigned int*)&verify_L_len) != RT_OK)
    {
      rtLog_Error("Failed to intiailize spake2+.  %s parameter invalid base64 string.", RT_CIPHER_SPAKE2_VERIFY_L);
      return rtErrorFromErrno(EINVAL);
    }

    if(rtMessage_GetString(opts, RT_CIPHER_SPAKE2_VERIFY_W0, &verify_w0_str) != RT_OK)
    {
      rtLog_Error("Failed to intiailize spake2+.  %s parameter is required but not found.", RT_CIPHER_SPAKE2_VERIFY_W0);
      return rtErrorFromErrno(EINVAL);
    }
    /* start fix 3 */
    if(!verify_w0_str || verify_w0_str[0] == '\0')
    {
      rtLog_Error("Failed to intiailize spake2+.  %s parameter is not a non-empty string.", RT_CIPHER_SPAKE2_VERIFY_W0);
      return rtErrorFromErrno(EINVAL);
    }
    /* end fix 3 */
    if(rtBase64_decode((unsigned char const*)verify_w0_str, (const unsigned int)strlen(verify_w0_str), 
                       (void**)&verify_w0, (unsigned int*)&verify_w0_len) != RT_OK)
    {
      rtLog_Error("Failed to intiailize spake2+.  %s parameter invalid base64 string.", RT_CIPHER_SPAKE2_VERIFY_L);
      return rtErrorFromErrno(EINVAL);
    }
  }
  else
  {
    if(rtMessage_GetString(opts, RT_CIPHER_SPAKE2_PSK, &psk) != RT_OK)
    {
      rtLog_Error("Failed to intiailize spake2+.  %s parameter is required but not found.", RT_CIPHER_SPAKE2_PSK);
      return rtErrorFromErrno(EINVAL);
    }
    /* start fix 4 */
    if(!psk)   /* the option exists but is not a string: strlen(NULL) below */
    {
      rtLog_Error("Failed to intiailize spake2+.  %s parameter is not a string.", RT_CIPHER_SPAKE2_PSK);
      return rtErrorFromErrno(EINVAL);
    }
    /* end fix 4 */
  }

  if ((ret = spake2plus_init( spake2_ctx,
                              client_id,
                              strlen(client_id),
                              server_id,
                              strlen(server_id),
                              auth_data,
                              strlen(auth_data),
                              group_name,
                              evpmd_name,
                              macfunc_name,
                              client_or_server)) != SPAKE2PLUS_OK)
  {
    rtLog_Error("Failed to intiailize spake2+. Err = %d", ret);
    return RT_FAIL;
  }

  if(is_server)
  {
    if ((ret = spake2plus_load_L_w0(*spake2_ctx,
                                     (uint8_t*)verify_L,
                                     verify_L_len,
                                     (uint8_t*)verify_w0,
                                     verify_w0_len)) != SPAKE2PLUS_OK)
    {
      rtLog_Error("Failed to initialize spake2+ verify data. Err = %d", ret);
      spake2plus_free(*spake2_ctx);
      return RT_FAIL;
    }
  }
  else
  {
    if ((ret = spake2plus_pwd_init(*spake2_ctx,
                                    (char*)psk,
                                    strlen(psk)
                                    )) != SPAKE2PLUS_OK)
    {
      rtLog_Error("Failed to initialize spake2+ password. Err = %d", ret);
      spake2plus_free(*spake2_ctx);
      return RT_FAIL;
    }
  }

  rtLog_Debug("Spake2+ %s created", (*spake2_ctx)->client_server == SPAKE2PLUS_SERVER ? "verifier" : "prover");
  return RT_OK;
}
