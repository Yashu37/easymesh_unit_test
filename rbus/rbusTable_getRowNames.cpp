/*
 * HANDLER: rbusTable_getRowNames (fixes 1-2 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:4722 (made extern "C"). Local array: fullName[RBUS_MAX_NAME_LENGTH = 256] per row, written by snprintf (bounded).
 * Scaffolding: RBUSLOG_* as no-ops, VERIFY_NULL as in rbus.c, rbusLegacyReturn_t, rbusCoreError_to_rbusError and CCSPError_to_rbusError copied from rbus.c, struct _rbusHandle =
 * the layout in common.h, and renamed (#define) stand-ins: rbuscore_FindClientPrivateConnection (the runner's private connection when it exists), rbusHandle_FetchGetTimeout
 * (fixed value) and rbus_invokeRemoteMethod2 (the first checks of the real one - no connection -> INVALID_STATE, object name of 256 characters or more -> INVALID_PARAM, strnlen of
 * the name like the real one - then records the request and builds the scripted response with the real rbusMessage_* calls). rbusMessage_*, rt_try_malloc and strdup are real.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"
#include "rbuscore_message.h"
#include "rbuscore_types.h"

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)
#define RBUS_HWDL_TYPE_REGULAR 0xD0D0
#define MAX_OBJECT_NAME_LENGTH 256
#define VERIFY_NULL(T)          if(NULL == T){ RBUSLOG_WARN(#T" is NULL"); return RBUS_ERROR_INVALID_INPUT; }
typedef struct _rtConnection* rtConnection;

typedef enum _rbus_legacy_returns {
    RBUS_LEGACY_ERR_SUCCESS = 100,
    RBUS_LEGACY_ERR_MEMORY_ALLOC_FAIL = 101,
    RBUS_LEGACY_ERR_FAILURE = 102,
    RBUS_LEGACY_ERR_NOT_CONNECT = 190,
    RBUS_LEGACY_ERR_TIMEOUT = 191,
    RBUS_LEGACY_ERR_NOT_EXIST = 192,
    RBUS_LEGACY_ERR_NOT_SUPPORT = 193,
    RBUS_LEGACY_ERR_RESOURCE_EXCEEDED = 9004,
    RBUS_LEGACY_ERR_INVALID_PARAMETER_NAME = 9005,
    RBUS_LEGACY_ERR_INVALID_PARAMETER_TYPE = 9006,
    RBUS_LEGACY_ERR_INVALID_PARAMETER_VALUE = 9007,
    RBUS_LEGACY_ERR_NOT_WRITABLE = 9008,
} rbusLegacyReturn_t;

static rbusError_t rbusCoreError_to_rbusError(rtError e)
{
  rbusError_t err;
  switch (e)
  {
    case RBUSCORE_SUCCESS:
      err = RBUS_ERROR_SUCCESS;
      break;
    case RBUSCORE_ERROR_GENERAL:
      err = RBUS_ERROR_BUS_ERROR;
      break;
    case RBUSCORE_ERROR_INVALID_PARAM:
      err = RBUS_ERROR_INVALID_INPUT;
      break;
    case RBUSCORE_ERROR_INVALID_STATE:
      err = RBUS_ERROR_SESSION_ALREADY_EXIST;
      break;
    case RBUSCORE_ERROR_INSUFFICIENT_MEMORY:
      err = RBUS_ERROR_OUT_OF_RESOURCES;
      break;
    case RBUSCORE_ERROR_REMOTE_END_DECLINED_TO_RESPOND:
      err = RBUS_ERROR_DESTINATION_RESPONSE_FAILURE;
      break;
    case RBUSCORE_ERROR_REMOTE_END_FAILED_TO_RESPOND:
      err = RBUS_ERROR_DESTINATION_RESPONSE_FAILURE;
      break;
    case RBUSCORE_ERROR_REMOTE_TIMED_OUT:
      err = RBUS_ERROR_TIMEOUT;
      break;
    case RBUSCORE_ERROR_MALFORMED_RESPONSE:
      err = RBUS_ERROR_INVALID_RESPONSE_FROM_DESTINATION;
      break;
    case RBUSCORE_ERROR_UNSUPPORTED_METHOD:
      err = RBUS_ERROR_INVALID_METHOD;
      break;
    case RBUSCORE_ERROR_UNSUPPORTED_EVENT:
      err = RBUS_ERROR_INVALID_EVENT;
      break;
    case RBUSCORE_ERROR_OUT_OF_RESOURCES:
      err = RBUS_ERROR_OUT_OF_RESOURCES;
      break;
    case RBUSCORE_ERROR_DESTINATION_UNREACHABLE:
      err = RBUS_ERROR_DESTINATION_NOT_REACHABLE;
      break;
    case RBUSCORE_SUCCESS_ASYNC:
      err = RBUS_ERROR_ASYNC_RESPONSE;
      break;
    case RBUSCORE_ERROR_SUBSCRIBE_NOT_HANDLED:
      err = RBUS_ERROR_INVALID_OPERATION;
      break;
    case RBUSCORE_ERROR_ENTRY_NOT_FOUND:
      err = RBUS_ERROR_DESTINATION_NOT_FOUND;
      break;
    default:
      err = RBUS_ERROR_BUS_ERROR;
      break;
  }
  return err;
}

static rbusError_t CCSPError_to_rbusError(rtError e)
{
  rbusError_t err;
  switch (e)
  {
    case RBUS_LEGACY_ERR_SUCCESS:
      err = RBUS_ERROR_SUCCESS;
      break;
    case RBUS_LEGACY_ERR_MEMORY_ALLOC_FAIL:
      err = RBUS_ERROR_OUT_OF_RESOURCES;
      break;
    case RBUS_LEGACY_ERR_FAILURE:
      err = RBUS_ERROR_BUS_ERROR;
      break;
    case RBUS_LEGACY_ERR_NOT_CONNECT:
      err = RBUS_ERROR_OUT_OF_RESOURCES;
      break;
    case RBUS_LEGACY_ERR_TIMEOUT:
      err = RBUS_ERROR_TIMEOUT;
      break;
    case RBUS_LEGACY_ERR_NOT_EXIST:
      err = RBUS_ERROR_DESTINATION_NOT_FOUND;
      break;
    case RBUS_LEGACY_ERR_NOT_SUPPORT:
      err = RBUS_ERROR_BUS_ERROR;
      break;
    case RBUS_LEGACY_ERR_RESOURCE_EXCEEDED:
      err = RBUS_ERROR_OUT_OF_RESOURCES;
      break;
    case RBUS_LEGACY_ERR_INVALID_PARAMETER_NAME:
      err = RBUS_ERROR_INVALID_NAMESPACE;
      break;
    case RBUS_LEGACY_ERR_INVALID_PARAMETER_TYPE:
      err = RBUS_ERROR_INVALID_PARAMETER_TYPE;
      break;
    case RBUS_LEGACY_ERR_INVALID_PARAMETER_VALUE:
     err = RBUS_ERROR_INVALID_PARAMETER_VALUE;
     break;
    case RBUS_LEGACY_ERR_NOT_WRITABLE:
     err = RBUS_ERROR_NOT_WRITABLE;
     break;
    default:
      err = RBUS_ERROR_BUS_ERROR;
      break;
  }
  return err;
}

std::vector<rgrn_req_t> rgrn_reqs;
int rgrn_core_rc = 0, rgrn_ret = 0, rgrn_count = 0, rgrn_rows = 0, rgrn_alias = 0, rgrn_inst = 0;
void *rgrn_priv_conn = NULL;
void (*rgrn_after_response)(struct _rbusMessage*) = NULL;

#define rbuscore_FindClientPrivateConnection harness_FindClientPrivateConnection
static rtConnection harness_FindClientPrivateConnection(const char *name) { (void)name; return (rtConnection)rgrn_priv_conn; }
#define rbusHandle_FetchGetTimeout harness_FetchGetTimeout
static uint32_t harness_FetchGetTimeout(rbusHandle_t h) { (void)h; return 15000; }
#define rbus_invokeRemoteMethod2 harness_invokeRemoteMethod2
static rbusCoreError_t harness_invokeRemoteMethod2(rtConnection myConn, const char * object_name, const char *method, rbusMessage out, uint32_t timeout, rbusMessage *in)
{
    if (NULL == myConn) return RBUSCORE_ERROR_INVALID_STATE;
    if (MAX_OBJECT_NAME_LENGTH <= strnlen(object_name, MAX_OBJECT_NAME_LENGTH)) return RBUSCORE_ERROR_INVALID_PARAM;
    char const *s = NULL; int32_t a = 0, b = 0;
    rbusMessage_GetString(out, &s); rbusMessage_GetInt32(out, &a); rbusMessage_GetInt32(out, &b);
    rgrn_reqs.push_back({std::string(s ? s : "(null)") + "|" + method, a, b, (void *)myConn, timeout});
    *in = NULL;
    if (rgrn_core_rc != 0) return (rbusCoreError_t)rgrn_core_rc;
    rbusMessage_Init(in);
    rbusMessage_SetInt32(*in, rgrn_ret);
    if (rgrn_count != -999) rbusMessage_SetInt32(*in, rgrn_count);
    for (int i = 0; i < rgrn_rows; i++) {
        int32_t inst = rgrn_inst == 1 ? 0 : rgrn_inst == 2 ? 2147483647 : rgrn_inst == 3 ? -7 : i + 1;
        rbusMessage_SetInt32(*in, inst);
        std::string al = rgrn_alias == 1 ? "alias" + std::to_string(i) : rgrn_alias == 2 ? ((i & 1) ? "alias" + std::to_string(i) : "") : rgrn_alias == 3 ? std::string(300, 'a') : "";
        rbusMessage_SetString(*in, al.c_str());
    }
    if (rgrn_after_response) rgrn_after_response(*in);
    return RBUSCORE_SUCCESS;
}

/* --- copied verbatim --- */
extern "C" rbusError_t rbusTable_getRowNames(
    rbusHandle_t handle,
    char const* tableName,
    rbusRowName_t** rowNames)
{
    rbusError_t errorcode = RBUS_ERROR_SUCCESS;
    rbusCoreError_t err = RBUSCORE_SUCCESS;
    rbusMessage request, response;
    struct _rbusHandle* handleInfo = (struct _rbusHandle*) handle;

    VERIFY_NULL(handle);

    /* start fix 1 */
    VERIFY_NULL(tableName);
    /* end fix 1 */
    /* start fix 2 */
    VERIFY_NULL(rowNames);
    /* end fix 2 */

    if (handleInfo->m_handleType != RBUS_HWDL_TYPE_REGULAR)
        return RBUS_ERROR_INVALID_HANDLE;

    *rowNames = NULL;

    rbusMessage_Init(&request);
    rbusMessage_SetString(request, tableName);
    rbusMessage_SetInt32(request, -1);/*nextLevel*/
    rbusMessage_SetInt32(request, 1);/*getRowNames*/

    RBUSLOG_DEBUG("Get row: %s", tableName);

    /* Find direct connection status */
    rtConnection myConn = rbuscore_FindClientPrivateConnection(tableName);

    if (NULL == myConn)
        myConn = handleInfo->m_connection;

    if((err = rbus_invokeRemoteMethod2(myConn, tableName, METHOD_GETPARAMETERNAMES, request, rbusHandle_FetchGetTimeout(handle), &response)) == RBUSCORE_SUCCESS)
    {
        rbusLegacyReturn_t legacyRetCode = RBUS_LEGACY_ERR_FAILURE;
        int ret = -1;

        rbusMessage_GetInt32(response, &ret);

        errorcode = (rbusError_t) ret;
        legacyRetCode = (rbusLegacyReturn_t) ret;

        if((errorcode == RBUS_ERROR_SUCCESS) || (legacyRetCode == RBUS_LEGACY_ERR_SUCCESS))
        {
            int count, i;
            rbusRowName_t* tmpNames = NULL;

            errorcode = RBUS_ERROR_SUCCESS;

            rbusMessage_GetInt32(response, &count);

            RBUSLOG_DEBUG("getparamnames %s got %d results", tableName, count);

            if(count > 0)
            {
                tmpNames = rt_try_malloc(count * sizeof(struct _rbusRowName));
                if(!tmpNames)
                {
                    RBUSLOG_ERROR("failed to malloc %d row names", count);
                    rbusMessage_Release(response);
                    return RBUS_ERROR_OUT_OF_RESOURCES;
                }
            }

            for(i = 0; i < count; ++i)
            {
                int32_t instNum;
                char const* alias = NULL;
                char fullName[RBUS_MAX_NAME_LENGTH];

                rbusMessage_GetInt32(response, &instNum);
                rbusMessage_GetString(response, &alias);
                snprintf(fullName, RBUS_MAX_NAME_LENGTH, "%s%d.", tableName, instNum);
                tmpNames[i].name = strdup(fullName);
                tmpNames[i].instNum = instNum;
                tmpNames[i].alias = alias && alias[0] != '\0' ? strdup(alias) : NULL;

                if(i < count -1)
                    tmpNames[i].next = &tmpNames[i+1];
                else
                    tmpNames[i].next = NULL;
            }

            *rowNames = tmpNames;
        }
        else
        {
            RBUSLOG_ERROR("getparamnames %s failed with provider err %d", tableName, err);
            if(legacyRetCode > RBUS_LEGACY_ERR_SUCCESS)
            {
                errorcode = CCSPError_to_rbusError(legacyRetCode);
            }
        }
        rbusMessage_Release(response);
    }
    else
    {
        RBUSLOG_ERROR("getparamnames %s failed with buss err %d", tableName, err);
        errorcode = rbusCoreError_to_rbusError(err);
    }
    return errorcode;
}
