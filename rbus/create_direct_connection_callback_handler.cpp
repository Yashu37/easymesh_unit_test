/*
 * HANDLER: _create_direct_connection_callback_handler (fixes 1-6 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:2760 (made extern "C"). Local arrays: ip[128] (the host part of consumerToBrokerConf, copied with
 * rtString_Copy(ip, conf, p - conf)) and daemonAddress[RBUS_DAEMON_CONF_LENGTH = 256] (snprintf, bounded). Scaffolding: RBUSLOG_* as no-ops, struct _rbusHandle / elementNode =
 * the layout in common.h, and three renamed (#define) stand-ins: retrieveInstanceElementEx (tokenizes on '.' and looks the path up in the runner's element map, strdup of the
 * name like the real one), rbuscore_startPrivateListener (records address / consumer / parameter) and rtConnection_GetReturnAddress (reads the connection like the real one:
 * con->inbox_name). rtString_Copy, rbusMessage_* are the real ones from librtMessage / librbuscore; __progname is the C library's.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "common.h"
#include "rbuscore_message.h"
#include "rbuscore_types.h"
#include "rtString.h"

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)
extern char* __progname;
#define RBUS_DAEMON_CONF_LENGTH     256

struct cdc_conn { const char *inbox_name; };
std::vector<cdc_call_t> cdc_calls;
std::vector<std::pair<std::string, elementNode*> > cdc_map;

#define retrieveInstanceElementEx harness_retrieveInstanceElementEx
static elementNode* harness_retrieveInstanceElementEx(rbusHandle_t handle, elementNode* root, const char* elmentName, bool syncTables)
{
    (void)handle; (void)syncTables;
    if (root == NULL) return NULL;
    std::string path; char* saveptr = NULL; char* name = strdup(elmentName);
    for (char* token = strtok_r(name, ".", &saveptr); token != NULL; token = strtok_r(NULL, ".", &saveptr)) { if (!path.empty()) path += "."; path += token; }
    free(name);
    for (size_t i = 0; i < cdc_map.size(); i++) if (cdc_map[i].first == path && !path.empty()) return cdc_map[i].second;
    return NULL;
}
static int _callback_handler(char const* destination, char const* method, rbusMessage request, void* userData, rbusMessage* response, const void* hdr) { (void)destination; (void)method; (void)request; (void)userData; (void)response; (void)hdr; return 0; }
#define rbuscore_startPrivateListener harness_startPrivateListener
static rbusCoreError_t harness_startPrivateListener(const char* pPrivateConnAddress, const char* pConsumerName, const char *pDMLName, void *handler, void * user_data)
{
    (void)handler; (void)user_data;
    cdc_calls.push_back({std::string(pPrivateConnAddress), std::string(pConsumerName ? pConsumerName : "(null)"), std::string(pDMLName)});
    return RBUSCORE_SUCCESS;
}
#define rtConnection_GetReturnAddress harness_GetReturnAddress
static const char* harness_GetReturnAddress(void* con) { return ((struct cdc_conn *)con)->inbox_name; }

/* --- copied verbatim --- */
extern "C" void _create_direct_connection_callback_handler (rbusHandle_t handle, rbusMessage request, rbusMessage *response)
{
    rbusCoreError_t ret = RBUSCORE_SUCCESS;
    struct _rbusHandle* handleInfo = handle;
    elementNode* el = NULL;
    char const* consumerName = NULL;
    char const* paramName = NULL;
    char const* consumerToBrokerConf = NULL;
    int32_t consumerPID = 0;
    char daemonAddress[RBUS_DAEMON_CONF_LENGTH] = "";


    /* start fix 1 */
    if (response == NULL) {
        return;
    }
    /* end fix 1 */
    /* start fix 2 */
    if ((handle == NULL) || (request == NULL)) {
        rbusMessage_Init(response);
        rbusMessage_SetInt32(*response, RBUSCORE_ERROR_INVALID_PARAM);
        return;
    }
    /* end fix 2 */

    rbusMessage_GetString(request, &consumerName);
    rbusMessage_GetInt32(request, &consumerPID);
    rbusMessage_GetString(request, &paramName);
    rbusMessage_GetString(request, &consumerToBrokerConf);

    rbusMessage_Init(response);

    /* start fix 3 */
    if ((consumerName == NULL) || (paramName == NULL) || (consumerToBrokerConf == NULL)) {
        rbusMessage_SetInt32(*response, RBUSCORE_ERROR_INVALID_PARAM);
        return;
    }
    /* end fix 3 */

    el = retrieveInstanceElementEx(handle, handleInfo->elementRoot, paramName, true);

    if (el)
    {
        if (0 == strncmp(consumerToBrokerConf, "unix", 4))
        {
            snprintf (daemonAddress, RBUS_DAEMON_CONF_LENGTH, "unix:///tmp/.direct_%s_%s", __progname, consumerName);
        }
        else
        {
            char ip[128];
            /* start fix 4 */
            if (strnlen(consumerToBrokerConf, 6) < 6)
            {
                rbusMessage_SetInt32(*response, RBUSCORE_ERROR_INVALID_PARAM);
                return;
            }
            /* end fix 4 */
            // the length of 6 for "tcp://"
            char const* p = strrchr(consumerToBrokerConf + 6, ':');
            if (!p)
            {
                RBUSLOG_WARN("invalid address string:%s", consumerToBrokerConf);
                ret = RBUSCORE_ERROR_INVALID_PARAM;
            }
            /* start fix 5 */
            else if ((size_t)(p - consumerToBrokerConf) >= sizeof(ip))
            {
                ret = RBUSCORE_ERROR_INVALID_PARAM;
            }
            /* end fix 5 */
            else
            {
                rtString_Copy(ip, consumerToBrokerConf, (p - consumerToBrokerConf));
                RBUSLOG_DEBUG ("parsing ip address:%s", ip);

                //FIXME :: The port must be within 65535 and unique to the consumer.
                // PID is something unique  but the same client can have direct connection to two different providers and that could lead to failure.

                // ex: if the consumer pid is 12345;
                //          Provider1 may open a private session on 127.0.0.1:12345
                //          Provider2 should not (could not) open private session on same address as 127.0.0.1:12345.
                // Provider 2 have to come up with some other logic

                // Note: On 32 Bit Linux, the max pid is 32768
                // Note: On 64 Bit Linux, the max pid is 4194303
                // Also, unique number free of 20, 21, 22, 80, 53, 123, 443, 8080, 10001(or actual rbus daemon port has to be arrived.
                // May be we must engage session manager to generate
                srand(time(NULL));
                uint32_t port = 0;
                do {
                    port =  rand() % 65535;
                } while (port < 8080);

                snprintf (daemonAddress, RBUS_DAEMON_CONF_LENGTH, "%s:%u", ip, port);
            }
        }
    }
    else
    {
        ret = RBUSCORE_ERROR_ENTRY_NOT_FOUND;
        RBUSLOG_WARN("invalid parameter name :%s", paramName);
    }

    /* start fix 6 */
    if ((RBUSCORE_SUCCESS == ret) && (handleInfo->m_connection == NULL))
    {
        ret = RBUSCORE_ERROR_INVALID_PARAM;
    }
    /* end fix 6 */
    rbusMessage_SetInt32(*response, ret);
    if (RBUSCORE_SUCCESS == ret)
    {
        rbuscore_startPrivateListener(daemonAddress, consumerName, paramName, _callback_handler, handle);

        rbusMessage_SetString(*response, rtConnection_GetReturnAddress(handleInfo->m_connection));
        rbusMessage_SetString(*response, daemonAddress);
    }
}
