/*
 * HANDLER: rbus_close (ORIGINAL, no fix applied)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:3183 (made extern "C"). Local array: filename[RTMSG_HEADER_MAX_TOPIC_LENGTH = 256], written by snprintf with size
 * 255 (bounded). Scaffolding: RBUSLOG_* as no-ops, VERIFY_NULL / VERIFY_HANDLE / HANDLE_*_MUTEX_* / LockMutex / ERROR_CHECK as in rbus.c / rbus_handle.h, struct _rbusHandle = the
 * layout in common.h, rbusEventSubscriptionInternal_t and rbusEventSubscriptionInternal_free as in rbus.c, and renamed (#define) stand-ins for what is not rbus_close itself:
 * rbusHandleList_IsValidHandle / _Remove (frees the handle like rtVector_Cleanup_Free) / _IsEmpty, _rbus_event_unsubscribe (removes the subscription from eventSubs unless it is
 * reported DESTINATION_NOT_FOUND, like the real one), rbusMessage_RemoveAllListeners, rbusSubscriptions_destroy, rbusValueChange_CloseHandle, rbusAsyncSubscribe_CloseHandle,
 * freeElementNode, rbus_unregisterObj, rbus_closeBrokerConnection and _rbus_open_pre_initialize (record the call, return what the runner scripted). rtVector_*,
 * rbusEventSubscription_free, pthread_* and remove() are the real ones.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include "common.h"
#include "rbuscore_types.h"

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)
#ifndef RTMSG_HEADER_MAX_TOPIC_LENGTH
#define RTMSG_HEADER_MAX_TOPIC_LENGTH 256
#endif
static pthread_mutex_t gMutex = PTHREAD_MUTEX_INITIALIZER;
#define LockMutex() pthread_mutex_lock(&gMutex)
#define UnlockMutex() pthread_mutex_unlock(&gMutex)
#define VERIFY_NULL(T)          if(NULL == T){ RBUSLOG_WARN(#T" is NULL"); return RBUS_ERROR_INVALID_INPUT; }
#define ERROR_CHECK(CMD) \
{ \
  int err; \
  if((err=CMD) != 0) \
  { \
    RBUSLOG_ERROR("Error %d:%s running command " #CMD, err, strerror(err)); \
  } \
}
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
#define HANDLE_SUBS_MUTEX_LOCK(HANDLE)     \
{                                                                         \
  int err;                                                                \
  rbusHandle_t pTmp = (rbusHandle_t) HANDLE;                              \
  if((err = pthread_mutex_lock(&pTmp->handle_subsMutex)) != 0)                 \
  {                                                                       \
    RBUSLOG_ERROR("Error @ mutex lock.. Err=%d:%s ", err, strerror(err)); \
  }                                                                       \
}
#define HANDLE_SUBS_MUTEX_UNLOCK(HANDLE)   \
{                                                                           \
  int err;                                                                  \
  rbusHandle_t pTmp = (rbusHandle_t) HANDLE;                                \
  if((err = pthread_mutex_unlock(&pTmp->handle_subsMutex)) != 0)                 \
  {                                                                         \
    RBUSLOG_ERROR("Error @ mutex unlock.. Err=%d:%s ", err, strerror(err)); \
  }                                                                         \
}
#define VERIFY_HANDLE(HANDLE)     \
{                                                                           \
    VERIFY_NULL(HANDLE);                                                    \
    rbusHandle_t pTmp = (rbusHandle_t) HANDLE;                              \
    if (!rbusHandleList_IsValidHandle(pTmp))                                \
    {                                                                       \
        RBUSLOG_ERROR("handle is invalid");                                 \
        return RBUS_ERROR_INVALID_HANDLE;                                   \
    }                                                                       \
}

/* rbusEventSubscriptionInternal_t: common.h (copied from rbus.c:114) */
extern "C" void rbusEventSubscription_free(void* p);
static void rbusEventSubscriptionInternal_free(void* p)
{
    rbusEventSubscriptionInternal_t* subInternal = (rbusEventSubscriptionInternal_t*)p;
    rbusEventSubscription_t* sub = subInternal->sub;
    subInternal->sub = NULL;
    free(subInternal);
    rbusEventSubscription_free(sub);
}

std::vector<std::string> rclose_calls;
std::vector<rbusHandle_t> rclose_list;
int rclose_unreg_rc = 0, rclose_broker_rc = 0;

#define rbusHandleList_IsValidHandle harness_IsValidHandle
static bool harness_IsValidHandle(struct _rbusHandle* h) { if (!h) return false; for (size_t i = 0; i < rclose_list.size(); i++) if (rclose_list[i] == h) return true; return false; }
#define rbusHandleList_Remove harness_Remove
static void harness_Remove(struct _rbusHandle* h)
{
    rclose_calls.push_back("remove");
    for (size_t i = 0; i < rclose_list.size(); i++) if (rclose_list[i] == h) { rclose_list.erase(rclose_list.begin() + (long)i); break; }
    free(h);   /* rtVector_Cleanup_Free */
}
#define rbusHandleList_IsEmpty harness_IsEmpty
static bool harness_IsEmpty(void) { return rclose_list.empty(); }
#define _rbus_event_unsubscribe harness_event_unsubscribe
static rbusError_t harness_event_unsubscribe(rbusHandle_t handle, rbusEventSubscriptionInternal_t* subInternal)
{
    rclose_calls.push_back(std::string("unsub:") + subInternal->sub->eventName);
    if (subInternal->subscriptionId == 1) { subInternal->dirty = true; return RBUS_ERROR_DESTINATION_NOT_FOUND; }
    rtVector_RemoveItem(handle->eventSubs, subInternal, NULL);
    return RBUS_ERROR_SUCCESS;
}
#define rbusMessage_RemoveAllListeners harness_RemoveAllListeners
static void harness_RemoveAllListeners(rbusHandle_t h) { (void)h; rclose_calls.push_back("listeners"); }
#define rbusSubscriptions_destroy harness_subscriptions_destroy
static void harness_subscriptions_destroy(void *s) { rclose_calls.push_back("subsdestroy"); free(s); }
#define rbusValueChange_CloseHandle harness_ValueChange_CloseHandle
static void harness_ValueChange_CloseHandle(rbusHandle_t h) { (void)h; rclose_calls.push_back("valuechange"); }
#define rbusAsyncSubscribe_CloseHandle harness_Async_CloseHandle
static void harness_Async_CloseHandle(rbusHandle_t h) { (void)h; rclose_calls.push_back("async"); }
#define freeElementNode harness_freeElementNode
static void harness_freeElementNode(void *n) { rclose_calls.push_back("freeelem"); free(n); }
#define rbus_unregisterObj harness_unregisterObj
static rbusCoreError_t harness_unregisterObj(const char *name) { rclose_calls.push_back(std::string("unreg:") + name); return (rbusCoreError_t)rclose_unreg_rc; }
#define rbus_closeBrokerConnection harness_closeBroker
static rbusCoreError_t harness_closeBroker(void) { rclose_calls.push_back("closebroker"); return (rbusCoreError_t)rclose_broker_rc; }
#define _rbus_open_pre_initialize harness_pre_initialize
static void harness_pre_initialize(bool retain) { rclose_calls.push_back(std::string("pre:") + (retain ? "1" : "0")); }

/* --- copied verbatim --- */
extern "C" rbusError_t rbus_close(rbusHandle_t handle)
{
    VERIFY_HANDLE(handle);
    rbusError_t ret = RBUS_ERROR_SUCCESS;
    rbusCoreError_t err = RBUSCORE_SUCCESS;
    struct _rbusHandle* handleInfo = (struct _rbusHandle*)handle;
    char* componentName = NULL;

    VERIFY_NULL(handle);

    RBUSLOG_INFO("rbus close for (%s)", handleInfo->componentName);

    LockMutex();
    char filename[RTMSG_HEADER_MAX_TOPIC_LENGTH];
    snprintf(filename, RTMSG_HEADER_MAX_TOPIC_LENGTH-1, "%s%d_%d", "/tmp/.rbus/", getpid(), handleInfo->componentId);
    int removeRet = remove(filename);
    if(removeRet != 0 && errno != ENOENT)
    {
        RBUSLOG_ERROR("remove(%s) failed with error %d", filename, errno);
    }

    HANDLE_EVENTSUBS_MUTEX_LOCK(handle);
    if(handleInfo->eventSubs)
    {
        int i;
        int count = (int)rtVector_Size(handleInfo->eventSubs);
        RBUSLOG_DEBUG("Cleaning up all (%d) subscriptions", count);
        for(i = 0; i < count; ++i)
        {
            rbusEventSubscriptionInternal_t* subInternal = NULL;
            subInternal = (rbusEventSubscriptionInternal_t*)rtVector_At(handleInfo->eventSubs, 0);
            ret = _rbus_event_unsubscribe(handle, subInternal);
            if (ret == RBUS_ERROR_DESTINATION_NOT_FOUND)
            {
                rtVector_RemoveItem(handleInfo->eventSubs, subInternal, rbusEventSubscriptionInternal_free);
            }
            else
            {
                rbusEventSubscriptionInternal_free(subInternal);
            }
            ret = RBUS_ERROR_SUCCESS;
        }
        rtVector_Destroy(handleInfo->eventSubs, NULL);
        handleInfo->eventSubs = NULL;
    }
    HANDLE_EVENTSUBS_MUTEX_UNLOCK(handle);

    if (handleInfo->messageCallbacks)
    {
        rbusMessage_RemoveAllListeners(handle);
        rtVector_Destroy(handleInfo->messageCallbacks, NULL);
        handleInfo->messageCallbacks = NULL;
    }

    if(handleInfo->subscriptions != NULL)
    {
        HANDLE_SUBS_MUTEX_LOCK(handle);
        rbusSubscriptions_destroy(handleInfo->subscriptions);
        HANDLE_SUBS_MUTEX_UNLOCK(handle);
        handleInfo->subscriptions = NULL;
    }

    rbusValueChange_CloseHandle(handle);//called before freeElementNode below

    rbusAsyncSubscribe_CloseHandle(handle);

    if(handleInfo->elementRoot)
    {
        freeElementNode(handleInfo->elementRoot);
        handleInfo->elementRoot = NULL;
    }

    if((err = rbus_unregisterObj(handleInfo->componentName)) != RBUSCORE_SUCCESS)
    {
        RBUSLOG_ERROR("(%s): unregisterObj error %d", handleInfo->componentName, err);
        ret = RBUS_ERROR_INVALID_HANDLE;
    }

    componentName = handleInfo->componentName;
    handleInfo->componentName=NULL;
    ERROR_CHECK(pthread_mutex_destroy(&handleInfo->handle_eventSubsMutex));
    ERROR_CHECK(pthread_mutex_destroy(&handleInfo->handle_subsMutex));
    rbusHandleList_Remove(handleInfo);

    if(rbusHandleList_IsEmpty())
    {
        RBUSLOG_DEBUG("(%s): closing broker connection", componentName);

#if 0
        //calling before closing connection
        if((err = rbus_unregisterClientDisconnectHandler()) != RBUSCORE_SUCCESS)
        {
            RBUSLOG_ERROR("(%s): rbus_unregisterClientDisconnectHandler error %d", componentName, err);
            ret = RBUS_ERROR_BUS_ERROR;
        }
#endif
        if((err = rbus_closeBrokerConnection()) != RBUSCORE_SUCCESS)
        {
            RBUSLOG_ERROR("(%s): rbus_closeBrokerConnection error %d", componentName, err);
            ret = RBUS_ERROR_BUS_ERROR;
        }

        _rbus_open_pre_initialize(false);
    }

    UnlockMutex();

    if(ret == RBUS_ERROR_SUCCESS)
        RBUSLOG_INFO("rbus close (%s) success", componentName);

    free(componentName);

    return ret;
}
