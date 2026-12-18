/*
 * HANDLER: rbusCloseDirect_SubRemove (fixes 1-2 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:379. Local array: rawDataTopic[RBUS_MAX_NAME_LENGTH = 256], filled only by snprintf (bounded)
 * and cleared with memset(strlen). Scaffolding: rbusEventSubscriptionInternal_t (rbus.c:114), RBUSLOG_* as no-ops, struct _rbusHandle reduced to the two connection
 * members the function writes / reads, rbusMessage_RemovePrivateListener / rbusMessage_AddListener renamed (#define) to stand-ins that read the handle like the real
 * ones and record topic / id / user data / connection and return the result scripted by the runner (the real ones need a running rtrouted),
 * _subscribe_rawdata_handler as a dummy. rtVector is the real one from librtMessage.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)

std::vector<rcd_call_t> rcd_calls;
int rcd_rm_rc = 0, rcd_add_rc = 0;

static void _subscribe_rawdata_handler(rbusHandle_t handle, void *message, void *userData) { (void)handle; (void)message; (void)userData; }
typedef void (*rbusMessageHandler_t)(rbusHandle_t, void *, void *);

#define rbusMessage_RemovePrivateListener harness_RemovePrivateListener
#define rbusMessage_AddListener harness_AddListener
static rbusError_t harness_RemovePrivateListener(rbusHandle_t handle, char const* expression, uint32_t subscriptionId)
{
    void *conn = handle->m_connection;   /* the real call uses handle->m_connection */
    rcd_calls.push_back({'R', std::string(expression), subscriptionId, NULL, conn});
    return (rbusError_t)rcd_rm_rc;
}
static rbusError_t harness_AddListener(rbusHandle_t handle, char const* expression, rbusMessageHandler_t handler, void* userData, uint32_t subscriptionId)
{
    void *conn = handle->m_connection; (void)handler;
    rcd_calls.push_back({'A', std::string(expression), subscriptionId, userData, conn});
    return (rbusError_t)rcd_add_rc;
}

/* --- copied verbatim --- */
extern "C" rbusError_t rbusCloseDirect_SubRemove(rbusHandle_t handle, rtVector eventSubs, char const* eventName)
{
    size_t i;
    rbusError_t errorcode = RBUS_ERROR_SUCCESS;
    rbusEventSubscriptionInternal_t* subInternal = NULL;
    char rawDataTopic[RBUS_MAX_NAME_LENGTH] = {0};

    /* start fix 1 */
    if ((handle == NULL) || (eventName == NULL)) {
        return RBUS_ERROR_INVALID_INPUT;
    }
    /* end fix 1 */
    for(i=0; i < rtVector_Size(eventSubs); ++i)
    {
        subInternal = (rbusEventSubscriptionInternal_t*)rtVector_At(eventSubs, i);
        /* start fix 2 */   /* original: if(subInternal && !strcmp(subInternal->sub->eventName, eventName) && subInternal->rawData) */
        if(subInternal && subInternal->sub && subInternal->sub->eventName && !strcmp(subInternal->sub->eventName, eventName) && subInternal->rawData)
        /* end fix 2 */
        {
            snprintf(rawDataTopic, RBUS_MAX_NAME_LENGTH, "%s", subInternal->sub->eventName);
            errorcode = rbusMessage_RemovePrivateListener(handle, rawDataTopic, subInternal->subscriptionId);
            if (errorcode != RBUS_ERROR_SUCCESS)
            {
                RBUSLOG_WARN("rbusMessage_RemovePrivateListener failed err:%d", errorcode);
            }
            handle->m_connection = handle->m_connectionParent; /* changed the handle m_connection of direct connection to use normal m_connection and used the same to add the rawdatatopic for normal connection*/
            memset(rawDataTopic, '\0', strlen(rawDataTopic));
            snprintf(rawDataTopic, RBUS_MAX_NAME_LENGTH, "rawdata.%s", subInternal->sub->eventName);
            errorcode = rbusMessage_AddListener(handle, rawDataTopic, _subscribe_rawdata_handler, (void *)(subInternal->sub), subInternal->subscriptionId);
            if(errorcode != RBUS_ERROR_SUCCESS)
            {
                RBUSLOG_ERROR("rbusMessage_AddListener failed err: %d", errorcode);
            }
        }
    }
    return errorcode;
}
