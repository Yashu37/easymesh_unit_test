/*
 * HANDLER: rbusEvent_SubscribeExRawData (ORIGINAL, crash reproducer: no fix applied)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:5612 (made extern "C"). Local array: rawDataTopic[RBUS_MAX_NAME_LENGTH = 256] ("rawdata.<event>" or the event name,
 * snprintf, bounded). Scaffolding: RBUSLOG_* as no-ops, VERIFY_NULL / VERIFY_ZERO as in rbus.c, HANDLE_EVENTSUBS_MUTEX_LOCK / UNLOCK as in rbus_handle.h, struct _rbusHandle = the
 * layout in common.h, rbusEventSubscriptionInternal_t (common.h), rbusEventSubscription_find copied from rbus.c, and renamed (#define) stand-ins: rbusEvent_SubscribeWithRetries
 * (the real one does strdup(eventName) before it can fail, so a NULL name faults there; records the call; on the scripted success it adds the raw-data wrapper to eventSubs),
 * rbusEvent_UnsubscribeEx, rbuscore_FindClientPrivateConnection, rbusMessage_HasListener / RemoveListener / AddListener / AddPrivateListener (record the call, return what the
 * runner scripted) and _subscribe_rawdata_handler (a dummy callback: only its identity is passed on). rtVector_*, rbusFilter_Compare are real.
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
#define VERIFY_ZERO(T)          if(0 == T){ RBUSLOG_WARN(#T" is 0"); return RBUS_ERROR_INVALID_INPUT; }
#define HANDLE_EVENTSUBS_MUTEX_LOCK(HANDLE)     \
{                                                                         \
  int err;                                                                \
  rbusHandle_t pTmp = (rbusHandle_t) HANDLE;                              \
  if((err = pthread_mutex_lock(&pTmp->handle_eventSubsMutex)) != 0)                 \
  {                                                                       \
    RBUSLOG_ERROR("Error @ mutex lock.. Err=%d:%s ", err, strerror(err)); \
  }                                                                       \
}
#define HANDLE_EVENTSUBS_MUTEX_UNLOCK(HANDLE)   \
{                                                                           \
  int err;                                                                  \
  rbusHandle_t pTmp = (rbusHandle_t) HANDLE;                                \
  if((err = pthread_mutex_unlock(&pTmp->handle_eventSubsMutex)) != 0)                 \
  {                                                                         \
    RBUSLOG_ERROR("Error @ mutex unlock.. Err=%d:%s ", err, strerror(err)); \
  }                                                                         \
}
extern "C" int rbusFilter_Compare(rbusFilter_t f1, rbusFilter_t f2);
typedef struct _rtConnection* rtConnection;

std::vector<std::string> rsx_calls;
int rsx_sub_rc[3] = {0, 0, 0}, rsx_nosub = 0, rsx_priv = 0, rsx_haslist = 0, rsx_rem_rc = 0, rsx_add_rc[3] = {0, 0, 0}, rsx_idx = 0;
void *rsx_last_sub = NULL;
void (*rsx_hook)(void *si, void *sub, void *name) = NULL;
static int rsx_conn_obj;
static int rsx_cur;   /* entry being processed, advanced by the subscribe stand-in */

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
    (void)handler; (void)userData; (void)async;
    int k = rsx_idx++; rsx_cur = k;
    size_t n = strlen(eventName) + 1; char *nm = (char *)malloc(n + ROD_GUARD); memcpy(nm, eventName, n);   /* strdup(eventName) of the real one: NULL faults here */
    rsx_calls.push_back(std::string("subscribe:") + eventName + "|" + std::to_string(timeout) + "|" + (filter ? "F" : "-") + std::to_string(interval) + "," + std::to_string(duration) + "|pub" + std::to_string((int)publishOnSubscribe) + "|raw" + std::to_string((int)rawData));
    if (rsx_sub_rc[k] != 0) { free(nm); return (rbusError_t)rsx_sub_rc[k]; }
    if (!((rsx_nosub >> k) & 1) && handle->eventSubs) {
        rbusEventSubscription_t *sub = (rbusEventSubscription_t *)calloc(1, sizeof(*sub) + ROD_GUARD);
        sub->eventName = nm; sub->interval = interval; sub->duration = duration;
        rbusEventSubscriptionInternal_t *si = (rbusEventSubscriptionInternal_t *)calloc(1, sizeof(*si) + ROD_GUARD); si->sub = sub; si->rawData = rawData; si->subscriptionId = 321 + (uint32_t)k;
        rtVector_PushBack(handle->eventSubs, si); rsx_last_sub = sub;
        if (rsx_hook) rsx_hook(si, sub, nm);
    } else free(nm);
    return RBUS_ERROR_SUCCESS;
}
#define rbusEvent_UnsubscribeEx harness_UnsubscribeEx
static rbusError_t harness_UnsubscribeEx(rbusHandle_t h, rbusEventSubscription_t* s, int n) { (void)h; (void)s; rsx_calls.push_back("unsubex:" + std::to_string(n)); return RBUS_ERROR_SUCCESS; }
#define rbuscore_FindClientPrivateConnection harness_FindClientPrivateConnection
static rtConnection harness_FindClientPrivateConnection(const char *name) { (void)name; return ((rsx_priv >> rsx_cur) & 1) ? (rtConnection)&rsx_conn_obj : NULL; }
#define rbusMessage_HasListener harness_HasListener
static int harness_HasListener(rbusHandle_t h, char const* topic) { (void)h; rsx_calls.push_back(std::string("has:") + topic); return (rsx_haslist >> rsx_cur) & 1; }
#define rbusMessage_RemoveListener harness_RemoveListener
static rbusError_t harness_RemoveListener(rbusHandle_t h, char const* expression, uint32_t id) { (void)h; rsx_calls.push_back(std::string("removelistener:") + expression + "|" + std::to_string(id)); return (rbusError_t)rsx_rem_rc; }
static void rsx_cb(rbusHandle_t h, void* msg, void* ud) { (void)h; (void)msg; (void)ud; }
#define _subscribe_rawdata_handler rsx_cb
#define rbusMessage_AddListener harness_AddListener
static rbusError_t harness_AddListener(rbusHandle_t h, char const* expression, void *handler, void* userData, uint32_t id)
{ (void)h; rsx_calls.push_back(std::string("addlistener:") + expression + "|" + std::to_string(id) + "|" + (handler == (void *)rsx_cb ? "cb" : "?") + "|" + (userData == rsx_last_sub ? "sub" : "?")); return (rbusError_t)rsx_add_rc[rsx_cur]; }
#define rbusMessage_AddPrivateListener harness_AddPrivateListener
static rbusError_t harness_AddPrivateListener(rbusHandle_t h, char const* expression, void *handler, void* userData, uint32_t id)
{ (void)h; rsx_calls.push_back(std::string("addprivate:") + expression + "|" + std::to_string(id) + "|" + (handler == (void *)rsx_cb ? "cb" : "?") + "|" + (userData == rsx_last_sub ? "sub" : "?")); return (rbusError_t)rsx_add_rc[rsx_cur]; }

extern "C" void rsx_user_handler(rbusHandle_t handle, rbusEvent_t const* event, rbusEventSubscription_t* subscription) { (void)handle; (void)event; (void)subscription; }

/* --- copied verbatim --- */
extern "C" rbusError_t rbusEvent_SubscribeExRawData(
    rbusHandle_t                handle,
    rbusEventSubscription_t*    subscription,
    int                         numSubscriptions,
    int                         timeout)
{
    rbusError_t errorcode = RBUS_ERROR_SUCCESS;
    struct _rbusHandle* handleInfo = (struct _rbusHandle*)handle;
    char rawDataTopic[RBUS_MAX_NAME_LENGTH] = {0};
    rbusEventSubscriptionInternal_t* subInternal;
    int i;

    VERIFY_NULL(handle);
    VERIFY_NULL(subscription);
    VERIFY_ZERO(numSubscriptions);

    if (handleInfo->m_handleType != RBUS_HWDL_TYPE_REGULAR)
        return RBUS_ERROR_INVALID_HANDLE;

    for(i = 0; i < numSubscriptions; ++i)
    {
        RBUSLOG_DEBUG ("Raw Data Subscription for %s", subscription[i].eventName);

        //FIXME/TODO -- since this is not using async path, this could block and thus block the rest of the subs to come
        //For rbusEvent_Subscribe, since it a single subscribe, blocking is fine but for rbusEvent_SubscribeEx,
        //where we can have multiple, we need to actually run all these in parallel.  So we might need to leverage
        //the asyncsubscribe api to handle this.
        if(!subscription[i].handler)
        {
            errorcode = RBUS_ERROR_INVALID_INPUT;
            break;
        }
        errorcode = rbusEvent_SubscribeWithRetries(
            handle, subscription[i].eventName, subscription[i].handler, subscription[i].userData,
            subscription[i].filter, subscription[i].interval, subscription[i].duration, timeout, NULL, subscription[i].publishOnSubscribe, true);
        if(errorcode != RBUS_ERROR_SUCCESS)
        {
            /*  Treat SubscribeEx like a transaction because
                if any subs fails, how will the user know which ones succeeded and which failed ?
                So, as a transaction, we just undo everything, which are all those from 0 to i-1.
            */
            if(i > 0)
                rbusEvent_UnsubscribeEx(handle, subscription, i);
            break;
        }
        else
        {
            HANDLE_EVENTSUBS_MUTEX_LOCK(handle);
            rtConnection myConn = rbuscore_FindClientPrivateConnection(subscription[i].eventName);
            if(myConn)
            {
                snprintf(rawDataTopic, RBUS_MAX_NAME_LENGTH, "rawdata.%s", subscription[i].eventName);
                subInternal = rbusEventSubscription_find(handleInfo->eventSubs, subscription[i].eventName, subscription[i].filter, subscription[i].interval, subscription[i].duration, true);
                if(subInternal && rbusMessage_HasListener(handle,rawDataTopic))
                {
                    errorcode = rbusMessage_RemoveListener(handle, rawDataTopic, subInternal->subscriptionId);
                    if (errorcode != RT_OK)
                    {
                        RBUSLOG_WARN("rbusMessage_RemoveListener:%d", errorcode);
                    }
                }
                memset(rawDataTopic, '\0', strlen(rawDataTopic));
                snprintf(rawDataTopic, RBUS_MAX_NAME_LENGTH, "%s", subscription[i].eventName);
                errorcode = rbusMessage_AddPrivateListener(handle, rawDataTopic, _subscribe_rawdata_handler, (void *)(subInternal->sub), subInternal->subscriptionId);
                if(errorcode != RBUS_ERROR_SUCCESS)
                {
                    RBUSLOG_ERROR("%s: Listener failed err: %d", __FUNCTION__, errorcode);
                }
            }
            else
            {
                subInternal = rbusEventSubscription_find(handleInfo->eventSubs, subscription[i].eventName, subscription[i].filter, subscription[i].interval, subscription[i].duration, true);
                snprintf(rawDataTopic, RBUS_MAX_NAME_LENGTH, "rawdata.%s", subscription[i].eventName);
                errorcode = rbusMessage_AddListener(handle, rawDataTopic,
                        _subscribe_rawdata_handler, (void *)(subInternal->sub), subInternal->subscriptionId);
                if(errorcode != RBUS_ERROR_SUCCESS)
                {
                    RBUSLOG_ERROR("%s: Listener failed err: %d", __FUNCTION__, errorcode);
                }
            }
            HANDLE_EVENTSUBS_MUTEX_UNLOCK(handle);
        }
    }

    return errorcode;
}
