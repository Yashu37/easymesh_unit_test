/*
 * HANDLER: rbusEvent_SubscribeRawData (ORIGINAL, no fix applied)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:5329 (made extern "C"). Local array: rawDataTopic[RBUS_MAX_NAME_LENGTH = 256] ("rawdata.<event>" or the event name,
 * snprintf, bounded). Scaffolding: RBUSLOG_* as no-ops, VERIFY_NULL as in rbus.c, struct _rbusHandle = the layout in common.h, rbusEventSubscriptionInternal_t (common.h),
 * rbusEventSubscription_find copied from rbus.c, and renamed (#define) stand-ins: rbusEvent_SubscribeWithRetries (records the call; on the scripted success it adds the raw-data
 * subscription wrapper the real one creates to eventSubs), rbuscore_FindClientPrivateConnection, rbusMessage_HasListener / RemoveListener / AddListener / AddPrivateListener
 * (record the call, return what the runner scripted) and _subscribe_rawdata_handler (a dummy callback: only its identity is passed on). rtVector_*, rbusFilter_Compare are real.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)
#define RBUS_HWDL_TYPE_REGULAR 0xD0D0
#define RT_OK 0
#define VERIFY_NULL(T)          if(NULL == T){ RBUSLOG_WARN(#T" is NULL"); return RBUS_ERROR_INVALID_INPUT; }
extern "C" int rbusFilter_Compare(rbusFilter_t f1, rbusFilter_t f2);
typedef struct _rtConnection* rtConnection;

std::vector<std::string> rsrd_calls;
int rsrd_sub_rc = 0, rsrd_nosub = 0, rsrd_priv = 0, rsrd_haslist = 0, rsrd_rem_rc = 0, rsrd_add_rc = 0;
void *rsrd_last_sub = NULL;
void (*rsrd_hook)(void *si, void *sub, void *name) = NULL;
static int rsrd_conn_obj;

static rbusEventSubscriptionInternal_t* rbusEventSubscription_find(rtVector eventSubs, char const* eventName,
        rbusFilter_t filter, uint32_t interval, uint32_t duration, bool rawData)
{
    /*FIXME - convert to map */
    size_t i;
    for(i=0; i < rtVector_Size(eventSubs); ++i)
    {
        rbusEventSubscriptionInternal_t* subInternal = (rbusEventSubscriptionInternal_t*)rtVector_At(eventSubs, i);
        if(subInternal && subInternal->sub && !strcmp(subInternal->sub->eventName, eventName) &&
                !rbusFilter_Compare(subInternal->sub->filter, filter) && (subInternal->sub->interval == interval) &&
                (subInternal->sub->duration == duration) && subInternal->rawData == rawData)
        {
            return subInternal;
        }
    }
    return NULL;
}

#define rbusEvent_SubscribeWithRetries harness_SubscribeWithRetries
static rbusError_t harness_SubscribeWithRetries(rbusHandle_t handle, char const* eventName, rbusEventHandler_t handler, void* userData, rbusFilter_t filter, uint32_t interval, uint32_t duration, int timeout, void* async, bool publishOnSubscribe, bool rawData)
{
    (void)handler; (void)userData; (void)async; (void)publishOnSubscribe;
    rsrd_calls.push_back(std::string("subscribe:") + eventName + "|" + std::to_string(timeout) + "|" + (filter ? "F" : "-") + std::to_string(interval) + "," + std::to_string(duration) + "|raw" + std::to_string((int)rawData));
    if (rsrd_sub_rc != 0) return (rbusError_t)rsrd_sub_rc;
    if (!rsrd_nosub && handle->eventSubs) {
        rbusEventSubscription_t *sub = (rbusEventSubscription_t *)calloc(1, sizeof(*sub) + ROD_GUARD);
        size_t n = strlen(eventName) + 1; char *nm = (char *)malloc(n + ROD_GUARD); memcpy(nm, eventName, n); sub->eventName = nm;
        rbusEventSubscriptionInternal_t *si = (rbusEventSubscriptionInternal_t *)calloc(1, sizeof(*si) + ROD_GUARD); si->sub = sub; si->rawData = rawData; si->subscriptionId = 321;
        rtVector_PushBack(handle->eventSubs, si); rsrd_last_sub = sub;
        if (rsrd_hook) rsrd_hook(si, sub, nm);
    }
    return RBUS_ERROR_SUCCESS;
}
#define rbuscore_FindClientPrivateConnection harness_FindClientPrivateConnection
static rtConnection harness_FindClientPrivateConnection(const char *name) { (void)name; return rsrd_priv ? (rtConnection)&rsrd_conn_obj : NULL; }
#define rbusMessage_HasListener harness_HasListener
static int harness_HasListener(rbusHandle_t h, char const* topic) { (void)h; rsrd_calls.push_back(std::string("has:") + topic); return rsrd_haslist; }
#define rbusMessage_RemoveListener harness_RemoveListener
static rbusError_t harness_RemoveListener(rbusHandle_t h, char const* expression, uint32_t id) { (void)h; rsrd_calls.push_back(std::string("removelistener:") + expression + "|" + std::to_string(id)); return (rbusError_t)rsrd_rem_rc; }
static void rsrd_cb(rbusHandle_t h, void* msg, void* ud) { (void)h; (void)msg; (void)ud; }
#define _subscribe_rawdata_handler rsrd_cb
#define rbusMessage_AddListener harness_AddListener
static rbusError_t harness_AddListener(rbusHandle_t h, char const* expression, void *handler, void* userData, uint32_t id)
{ (void)h; rsrd_calls.push_back(std::string("addlistener:") + expression + "|" + std::to_string(id) + "|" + (handler == (void *)rsrd_cb ? "cb" : "?") + "|" + (userData == rsrd_last_sub ? "sub" : "?")); return (rbusError_t)rsrd_add_rc; }
#define rbusMessage_AddPrivateListener harness_AddPrivateListener
static rbusError_t harness_AddPrivateListener(rbusHandle_t h, char const* expression, void *handler, void* userData, uint32_t id)
{ (void)h; rsrd_calls.push_back(std::string("addprivate:") + expression + "|" + std::to_string(id) + "|" + (handler == (void *)rsrd_cb ? "cb" : "?") + "|" + (userData == rsrd_last_sub ? "sub" : "?")); return (rbusError_t)rsrd_add_rc; }

extern "C" void rsrd_user_handler(rbusHandle_t handle, rbusEvent_t const* event, rbusEventSubscription_t* subscription) { (void)handle; (void)event; (void)subscription; }

/* --- copied verbatim --- */
extern "C" rbusError_t rbusEvent_SubscribeRawData(
    rbusHandle_t        handle,
    char const*         eventName,
    rbusEventHandler_t  handler,
    void*               userData,
    int                 timeout)
{
    rbusError_t errorcode = RBUS_ERROR_SUCCESS;
    char rawDataTopic[RBUS_MAX_NAME_LENGTH] = {0};
    rbusEventSubscriptionInternal_t* subInternal = NULL;
    struct _rbusHandle* handleInfo = (struct _rbusHandle*)handle;

    VERIFY_NULL(handle);
    VERIFY_NULL(eventName);
    VERIFY_NULL(handler);

    if (handleInfo->m_handleType != RBUS_HWDL_TYPE_REGULAR)
        return RBUS_ERROR_INVALID_HANDLE;

    RBUSLOG_DEBUG("SubscribeRawData for %s", eventName);

    errorcode = rbusEvent_SubscribeWithRetries(handle, eventName, handler, userData, NULL, 0, 0 , timeout, NULL, false, true);
    if(errorcode != RBUS_ERROR_SUCCESS)
    {
        RBUSLOG_ERROR("Subscribe failed err: %d", errorcode);
        return errorcode;
    }

    rtConnection myConn = rbuscore_FindClientPrivateConnection(eventName);
    if(myConn)
    {
        snprintf(rawDataTopic, RBUS_MAX_NAME_LENGTH, "rawdata.%s", eventName);
        subInternal = rbusEventSubscription_find(handleInfo->eventSubs, eventName, NULL, 0, 0, true);
        if(subInternal && rbusMessage_HasListener(handle,rawDataTopic))
        {
            errorcode = rbusMessage_RemoveListener(handle, rawDataTopic, subInternal->subscriptionId);
            if (errorcode != RT_OK)
            {
                RBUSLOG_WARN("rbusMessage_RemoveListener:%d", errorcode);
            }
        }
        memset(rawDataTopic, '\0', strlen(rawDataTopic));
        snprintf(rawDataTopic, RBUS_MAX_NAME_LENGTH, "%s", eventName);
        if(subInternal)
        {
            errorcode = rbusMessage_AddPrivateListener(handle, rawDataTopic, _subscribe_rawdata_handler, (void *)(subInternal->sub), subInternal->subscriptionId);
        }
        else
        {
            RBUSLOG_ERROR("SubscribeRawData: subInternal is NULL for %s", eventName);
            errorcode = RBUS_ERROR_INVALID_INPUT;
        }
        if(errorcode != RBUS_ERROR_SUCCESS)
        {
            RBUSLOG_ERROR("%s: Listener failed err: %d", __FUNCTION__, errorcode);
        }
    }
    else
    {
        subInternal = rbusEventSubscription_find(handleInfo->eventSubs, eventName, NULL, 0, 0, true);
        snprintf(rawDataTopic, RBUS_MAX_NAME_LENGTH, "rawdata.%s", eventName);
        if(subInternal)
        {
            errorcode = rbusMessage_AddListener(handle, rawDataTopic,
                    _subscribe_rawdata_handler, (void *)(subInternal->sub), subInternal->subscriptionId);
        }
        else
        {
            RBUSLOG_ERROR("SubscribeRawData: subInternal is NULL for %s", eventName);
            errorcode = RBUS_ERROR_INVALID_INPUT;
        }
        if(errorcode != RBUS_ERROR_SUCCESS)
        {
            RBUSLOG_ERROR("%s: Listener failed err: %d", __FUNCTION__, errorcode);
        }
    }
    return errorcode;
}
