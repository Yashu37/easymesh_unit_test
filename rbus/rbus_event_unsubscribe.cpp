/*
 * HANDLER: _rbus_event_unsubscribe (fixes 1-2 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:5006 (made extern "C"). Local array: rawDataTopic[RBUS_MAX_NAME_LENGTH = 256] ("rawdata.<event>", snprintf, bounded).
 * Scaffolding: RBUSLOG_* as no-ops, struct _rbusHandle = the layout in common.h, rbusEventSubscriptionInternal_t (common.h), rbusEvent_CreateSubscribePayload copied from rbus.c, and
 * renamed (#define) stand-ins: rbuscore_FindClientPrivateConnection, rbusMessage_RemovePrivateListener / HasListener / RemoveListener (record the call, return what the runner
 * scripted) and rbus_unsubscribeFromEvent (the checks of the real one - NULL object and event -> INVALID_PARAM, object name of 256 characters or more -> INVALID_PARAM - then records
 * the call with the decoded payload and returns the scripted result). rtVector_RemoveItem, rbusMessage_*, rbusFilter_AppendToMessage are the real ones.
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
#define MAX_OBJECT_NAME_LENGTH 256
typedef struct _rtConnection* rtConnection;
extern "C" void rbusFilter_AppendToMessage(rbusFilter_t filter, rbusMessage msg);

std::vector<std::string> reu_calls;
int reu_core_rc = 0, reu_priv = 0, reu_haslist = 0;
void (*reu_after_payload)(struct _rbusMessage*) = NULL;
static int reu_conn_obj;

#define rbuscore_FindClientPrivateConnection harness_FindClientPrivateConnection
static rtConnection harness_FindClientPrivateConnection(const char *name) { (void)name; return reu_priv ? (rtConnection)&reu_conn_obj : NULL; }
#define rbusMessage_RemovePrivateListener harness_RemovePrivateListener
static rbusError_t harness_RemovePrivateListener(rbusHandle_t h, char const* expression, uint32_t id) { (void)h; reu_calls.push_back(std::string("removeprivate:") + expression + "|" + std::to_string(id)); return RBUS_ERROR_SUCCESS; }
#define rbusMessage_HasListener harness_HasListener
static int harness_HasListener(rbusHandle_t h, char const* topic) { (void)h; reu_calls.push_back(std::string("has:") + topic); return reu_haslist; }
#define rbusMessage_RemoveListener harness_RemoveListener
static rbusError_t harness_RemoveListener(rbusHandle_t h, char const* expression, uint32_t id) { (void)h; reu_calls.push_back(std::string("removelistener:") + expression + "|" + std::to_string(id)); return RBUS_ERROR_SUCCESS; }
#define rbus_unsubscribeFromEvent harness_unsubscribeFromEvent
static rbusCoreError_t harness_unsubscribeFromEvent(const char * object_name, const char * event_name, const rbusMessage payload, bool rawData)
{
    if (object_name == NULL && event_name != NULL) object_name = event_name;
    if (NULL == object_name) return RBUSCORE_ERROR_INVALID_PARAM;
    if (MAX_OBJECT_NAME_LENGTH <= strnlen(object_name, MAX_OBJECT_NAME_LENGTH)) return RBUSCORE_ERROR_INVALID_PARAM;
    if (reu_after_payload && payload) reu_after_payload(payload);
    int32_t comp = -1, interval = -1, duration = -1, hf = -1;
    if (payload) { rbusMessage_GetInt32(payload, &comp); rbusMessage_GetInt32(payload, &interval); rbusMessage_GetInt32(payload, &duration); rbusMessage_GetInt32(payload, &hf); }
    reu_calls.push_back(std::string("unsub:") + object_name + "|" + std::to_string((int)rawData) + "|" + std::to_string(comp) + "," + std::to_string(interval) + "," + std::to_string(duration) + "," + std::to_string(hf));
    return (rbusCoreError_t)reu_core_rc;
}

static rbusMessage rbusEvent_CreateSubscribePayload(rbusEventSubscription_t* sub, int32_t componentId)
{
    rbusMessage payload = NULL;

    rbusMessage_Init(&payload);

    rbusMessage_SetInt32(payload, componentId);
    rbusMessage_SetInt32(payload, sub->interval);
    rbusMessage_SetInt32(payload, sub->duration);

    if(sub->filter)
    {
        rbusMessage_SetInt32(payload, 1);
        rbusFilter_AppendToMessage(sub->filter, payload);
    }
    else
    {
        rbusMessage_SetInt32(payload, 0);
    }

    return payload;
}

/* --- copied verbatim --- */
extern "C" rbusError_t _rbus_event_unsubscribe(
        rbusHandle_t handle,
        rbusEventSubscriptionInternal_t* subInternal)
{
    rbusError_t errorcode = RBUS_ERROR_SUCCESS;
    struct _rbusHandle* handleInfo = (struct _rbusHandle*)handle;
    char rawDataTopic[RBUS_MAX_NAME_LENGTH] = {0};
    /* start fix 1 */
    rbusEventSubscription_t* subscription = NULL;
    if ((handleInfo == NULL) || (subInternal == NULL) || (subInternal->sub == NULL))
    {
        return RBUS_ERROR_INVALID_INPUT;
    }
    subscription = (rbusEventSubscription_t*)subInternal->sub;
    /* end fix 1 */
    /* start fix 2 */
    if (handleInfo->eventSubs == NULL)
    {
        return RBUS_ERROR_INVALID_INPUT;
    }
    /* end fix 2 */

    RBUSLOG_DEBUG("unsubscribe for %s", subscription->eventName);

    rbusCoreError_t coreerr;
    rbusMessage payload;

    payload = rbusEvent_CreateSubscribePayload(subscription, handleInfo->componentId);

    if(subInternal->rawData)
    {
        rtConnection myConn = rbuscore_FindClientPrivateConnection(subInternal->sub->eventName);
        if(myConn)
        {
            errorcode = rbusMessage_RemovePrivateListener(handle, subInternal->sub->eventName, subInternal->subscriptionId);
            if (errorcode != RBUS_ERROR_SUCCESS)
            {
                RBUSLOG_WARN("rtConnection_RemovePrivateListener failed err:%d", errorcode);
            }
        }
        else
        {
            snprintf(rawDataTopic, RBUS_MAX_NAME_LENGTH, "rawdata.%s", subInternal->sub->eventName);
            if(rbusMessage_HasListener(handle, rawDataTopic))
            {
                if(RBUS_ERROR_SUCCESS != rbusMessage_RemoveListener(handle, rawDataTopic, subInternal->subscriptionId))
                {
                    RBUSLOG_WARN("%s: Remove listener failed err: %d", __FUNCTION__, errorcode);
                }
            }
        }
    }

    coreerr = rbus_unsubscribeFromEvent(NULL, subscription->eventName, payload, subInternal->rawData);

    if(payload)
    {
        rbusMessage_Release(payload);
    }

    if(coreerr != RBUSCORE_SUCCESS)
    {
        if(coreerr == RBUSCORE_ERROR_ENTRY_NOT_FOUND)
        {
            subInternal->dirty = true;
            RBUSLOG_DEBUG ("%s unsubscription failed because no provider could be found"
                    "and subscriber marked as dirty", subscription->eventName);
            errorcode = RBUS_ERROR_DESTINATION_NOT_FOUND;
        }
        else
        {
            RBUSLOG_WARN("%s unsubscription failed with return code %d but subscription removed from the list",
                    subscription->eventName, coreerr);
            rtVector_RemoveItem(handleInfo->eventSubs, subInternal, NULL);
        }
    }
    else
    {
        /* eventsubs already protected being invoked, so it's safely remove from eventsubs.*/
        rtVector_RemoveItem(handleInfo->eventSubs, subInternal, NULL);
    }
    return errorcode;
}
