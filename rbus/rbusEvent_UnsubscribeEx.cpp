/*
 * HANDLER: rbusEvent_UnsubscribeEx (ORIGINAL, crash reproducer: no fix applied)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:5823 (made extern "C"). Local array: topic[RBUS_MAX_NAME_LENGTH = 256] ("<id>.<event>", snprintf, bounded).
 * Scaffolding: RBUSLOG_* as no-ops, VERIFY_NULL / VERIFY_ZERO / HANDLE_EVENTSUBS_MUTEX_* as in rbus.c, struct _rbusHandle = the layout in common.h, rbusEventSubscriptionInternal_t
 * (common.h), rbusEventSubscription_find copied from rbus.c, and renamed (#define) stand-ins that record the call and return what the runner scripted:
 * rbusMessage_HasListener / RemoveListener, _rbus_event_unsubscribe, rbusEventSubscriptionInternal_free (records only, the runner owns the memory) and
 * _rbus_AsyncSubscribe_remove_subscription. rtVector_*, rbusFilter_Compare are real.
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

std::vector<std::string> rus_calls;
int rus_has = 0, rus_rm_rc = 0, rus_unsub_rc[3] = {0, 0, 0}, rus_async_rc = 0;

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

#define rbusMessage_HasListener harness_HasListener
static int harness_HasListener(rbusHandle_t h, char const* topic) { (void)h; rus_calls.push_back(std::string("has:") + topic); int k = atoi(topic) - 500; return (k >= 0 && k < 3) ? (rus_has >> k) & 1 : 0; }
#define rbusMessage_RemoveListener harness_RemoveListener
static rbusError_t harness_RemoveListener(rbusHandle_t h, char const* expression, uint32_t id) { (void)h; rus_calls.push_back(std::string("removelistener:") + expression + "|" + std::to_string(id)); return (rbusError_t)rus_rm_rc; }
#define _rbus_event_unsubscribe harness_event_unsubscribe
static rbusError_t harness_event_unsubscribe(rbusHandle_t h, rbusEventSubscriptionInternal_t* si)
{ (void)h; rus_calls.push_back("unsub:" + std::to_string(si->subscriptionId)); int k = (int)si->subscriptionId - 500; return (rbusError_t)((k >= 0 && k < 3) ? rus_unsub_rc[k] : 0); }
#define rbusEventSubscriptionInternal_free harness_internal_free
static void harness_internal_free(rbusEventSubscriptionInternal_t* si) { rus_calls.push_back(std::string("free:") + si->sub->eventName); }
#define _rbus_AsyncSubscribe_remove_subscription harness_async_remove
static rbusError_t harness_async_remove(rbusHandle_t h, rbusEventSubscription_t* s) { (void)h; rus_calls.push_back(std::string("async:") + (s->eventName ? s->eventName : "(null)")); return (rbusError_t)rus_async_rc; }

/* --- copied verbatim --- */
extern "C" rbusError_t rbusEvent_UnsubscribeEx(
        rbusHandle_t                handle,
        rbusEventSubscription_t*    subscription,
        int                         numSubscriptions)
{
    rbusError_t errorcode = RBUS_ERROR_SUCCESS;
    struct _rbusHandle* handleInfo = (struct _rbusHandle*)handle;

    VERIFY_NULL(handle);
    VERIFY_NULL(subscription);
    VERIFY_ZERO(numSubscriptions);
    char topic[RBUS_MAX_NAME_LENGTH] = {0};

    if (handleInfo->m_handleType != RBUS_HWDL_TYPE_REGULAR)
        return RBUS_ERROR_INVALID_HANDLE;

    int i;

    //TODO we will call unsubscribe for every sub in list
    //if any unsubscribe fails below we use RBUS_ERROR_BUS_ERROR for return error
    //The caller will have no idea which ones failed to unsub and which succeeded (if any)
    //and unlike SubscribeEx, I don't think we can treat this like a transactions because
    //its assumed that caller has successfully subscribed before so we need to attempt all
    //to get as many as possible unsubscribed and off the bus

    for(i = 0; i < numSubscriptions; ++i)
    {
        HANDLE_EVENTSUBS_MUTEX_LOCK(handleInfo);
        rbusEventSubscriptionInternal_t* subInternal = NULL;
        subInternal = rbusEventSubscription_find(handleInfo->eventSubs, subscription[i].eventName,
                subscription[i].filter, subscription[i].interval, subscription[i].duration, false);
        if(subInternal)
        {
            snprintf(topic, RBUS_MAX_NAME_LENGTH, "%d.%s", subInternal->subscriptionId, subInternal->sub->eventName);
            if(rbusMessage_HasListener(handle, topic))
            {
                errorcode = rbusMessage_RemoveListener(handle, topic, subInternal->subscriptionId);
                if (errorcode != RBUS_ERROR_SUCCESS)
                {
                    RBUSLOG_WARN("rbusMessage_RemoveListener failed err:%d", errorcode);
                }
            }
            errorcode = _rbus_event_unsubscribe(handle, subInternal);
            if(errorcode != RBUS_ERROR_DESTINATION_NOT_FOUND)
            {
                rbusEventSubscriptionInternal_free(subInternal);
            }
            else
                errorcode = RBUS_ERROR_SUCCESS;
        }
        else
        {
            errorcode = _rbus_AsyncSubscribe_remove_subscription(handle, &subscription[i]);
        }
        HANDLE_EVENTSUBS_MUTEX_UNLOCK(handleInfo);
    }
    return errorcode;
}
