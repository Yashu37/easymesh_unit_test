/*
 * HANDLER: _subscribe_rawdata_handler (fixes 1-2 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:5279 (made extern "C"). Local array: rawDataTopic[RBUS_MAX_NAME_LENGTH = 256] ("rawdata.<event>", snprintf, bounded).
 * Scaffolding: RBUSLOG_* as no-ops, HANDLE_EVENTSUBS_MUTEX_LOCK / UNLOCK as in rbus_handle.h, struct _rbusHandle = the layout in common.h, rbusEventSubscriptionInternal_t
 * (common.h), rbusEventSubscription_find and rbusEventSubscriptionInternal_free copied from rbus.c (the latter also records "free:<event>"), and renamed (#define) stand-ins:
 * _rbus_event_unsubscribe (records the call, removes the subscription from eventSubs unless it is scripted DESTINATION_NOT_FOUND, like the real one),
 * rbusMessage_HasListener / rbusMessage_RemoveListener (record the call, HasListener returns what the runner scripted). rtVector_*, rbusFilter_Compare, rbusEventSubscription_free
 * are the real ones.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)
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
extern "C" void rbusEventSubscription_free(void* p);
extern "C" int rbusFilter_Compare(rbusFilter_t f1, rbusFilter_t f2);

std::vector<std::string> reh_calls;
int reh_unsub_rc = 0, reh_haslist = 0;

static void rbusEventSubscriptionInternal_free(void* p)
{
    rbusEventSubscriptionInternal_t* subInternal = (rbusEventSubscriptionInternal_t*)p;
    rbusEventSubscription_t* sub = subInternal->sub;
    reh_calls.push_back(std::string("free:") + sub->eventName);   /* harness: record */
    subInternal->sub = NULL;
    free(subInternal);
    rbusEventSubscription_free(sub);
}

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

#define _rbus_event_unsubscribe harness_event_unsubscribe
static rbusError_t harness_event_unsubscribe(rbusHandle_t handle, rbusEventSubscriptionInternal_t* subInternal)
{
    reh_calls.push_back(std::string("unsub:") + subInternal->sub->eventName);
    if (reh_unsub_rc == RBUS_ERROR_DESTINATION_NOT_FOUND) return RBUS_ERROR_DESTINATION_NOT_FOUND;
    rtVector_RemoveItem(handle->eventSubs, subInternal, NULL);
    return RBUS_ERROR_SUCCESS;
}
#define rbusMessage_HasListener harness_HasListener
static int harness_HasListener(rbusHandle_t h, char const* topic) { (void)h; reh_calls.push_back(std::string("has:") + topic); return reh_haslist; }
#define rbusMessage_RemoveListener harness_RemoveListener
static rbusError_t harness_RemoveListener(rbusHandle_t h, char const* expression, uint32_t id) { (void)h; reh_calls.push_back(std::string("removelistener:") + expression + "|" + std::to_string(id)); return RBUS_ERROR_SUCCESS; }

extern "C" void reh_handler(rbusHandle_t handle, rbusEventRawData_t const* eventData, rbusEventSubscription_t* subscription)
{
    (void)handle;
    reh_calls.push_back(std::string("handler:") + eventData->name + "|" + std::to_string(eventData->rawDataLen) + "|" + (eventData->rawData ? std::string((const char *)eventData->rawData, eventData->rawDataLen < 64 ? eventData->rawDataLen : 64) : "(null)") + "|" + (subscription->eventName ? subscription->eventName : "(null)"));
}

/* --- copied verbatim --- */
extern "C" void _subscribe_rawdata_handler(rbusHandle_t handle, rbusMessage_t* msg, void * userData)
{
    rbusEventRawData_t event = {0};
    char rawDataTopic[RBUS_MAX_NAME_LENGTH] = {0};
    rbusError_t errorcode = RBUS_ERROR_SUCCESS;
    /* start fix 1 */
    if ((msg == NULL) || (handle == NULL))
    {
        return;
    }
    /* end fix 1 */
    event.name = msg->topic;
    event.rawData = msg->data;
    event.rawDataLen = msg->length;
    struct _rbusHandle* handleInfo = (struct _rbusHandle*)handle;
    if (userData)
    {
        rbusEventSubscription_t *ptmp = (rbusEventSubscription_t *)userData;
        if (ptmp)
        {
            HANDLE_EVENTSUBS_MUTEX_LOCK(handle);
            /* start fix 2 */
            rbusEventSubscriptionInternal_t *subInternal = (ptmp->eventName == NULL) ? NULL : rbusEventSubscription_find(handleInfo->eventSubs,
                    ptmp->eventName, ptmp->filter, ptmp->interval, ptmp->duration, true);
            /* end fix 2 */
            if (subInternal && subInternal->dirty)
            {
                errorcode =  _rbus_event_unsubscribe(handle, subInternal);
                if(errorcode == RBUS_ERROR_DESTINATION_NOT_FOUND)
                {
                    RBUSLOG_DEBUG ("%s unsubscription failed because no provider could be found"
                            "and subscriber marked as dirty", subInternal->sub->eventName);
                }
                else
                {
                    snprintf(rawDataTopic, RBUS_MAX_NAME_LENGTH, "rawdata.%s", subInternal->sub->eventName);
                    if(rbusMessage_HasListener(handle, rawDataTopic))
                    {
                        if(RBUS_ERROR_SUCCESS != rbusMessage_RemoveListener(handle, rawDataTopic, subInternal->subscriptionId))
                        {
                            RBUSLOG_WARN("Remove listener failed err: %d", errorcode);
                        }
                        rbusEventSubscriptionInternal_free(subInternal);
                    }
                    HANDLE_EVENTSUBS_MUTEX_UNLOCK(handle);
                    return;
                }
            }
            HANDLE_EVENTSUBS_MUTEX_UNLOCK(handle);
        }
        rbusEventHandlerRawData_t eventHandlerFuncPtr = ptmp->handler;
        if(eventHandlerFuncPtr)
            (eventHandlerFuncPtr)(handle, &event, ptmp);
        else
            RBUSLOG_WARN("eventHandlerFuncPtr is NULL");
    }
}
