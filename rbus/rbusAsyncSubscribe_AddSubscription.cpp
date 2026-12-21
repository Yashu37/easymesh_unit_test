/*
 * HANDLER: rbusAsyncSubscribe_AddSubscription (ORIGINAL)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rbus/rbus_asyncsubscribe.c:448 (renamed harness_rbusAsyncSubscribe_AddSubscription so the
 * librbus copy is not replaced), together with the pieces it uses, also verbatim: rbusAsyncSubscribeRetrier_Init, the INIT / LOCK / UNLOCK / ERROR_CHECK macros, the gRetrierObj / gRetrier
 * statics and rbusAsyncSubscribeRetrier_StartWorker.
 * Local array: char tbuff[50], filled by rtTime_ToString(&item->startTime, tbuff) in the RBUSLOG_INFO call.
 * Scaffolding: RBUSLOG_* are variadic functions that format their arguments with vsnprintf into a local buffer (the real rtLog_*Print format them, so the eventName string and the
 * rtTime_ToString(...) result are read exactly as in the library). AsyncSubscribeRetrier_threadFunc is a stand-in (ad_worker): it parks on condItemAdded until isRunning is cleared and
 * counts its start and every wake-up (ad_starts / ad_wakes); the real one needs a broker. rbusMessage_Retain / Release, rtTime_*, rtList_*, rt_malloc, pthread_* are the real ones.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <rtTime.h>
#include <rtList.h>
#include "common.h"

typedef struct _rbusMessage* rbusMessage;
extern "C" void rbusMessage_Retain(rbusMessage message);
#define VERIFY_NULL(T) if(NULL == T){ return; }
static void harness_log(const char* format, ...) { char b[512]; va_list ap; va_start(ap, format); vsnprintf(b, sizeof b, format, ap); va_end(ap); }
#define RBUSLOG_DEBUG(...) harness_log(__VA_ARGS__)
#define RBUSLOG_INFO(...)  harness_log(__VA_ARGS__)
#define RBUSLOG_WARN(...)  harness_log(__VA_ARGS__)
#define RBUSLOG_ERROR(...) harness_log(__VA_ARGS__)
#define ERROR_CHECK(CMD) \
{ \
  int err; \
  if((err=CMD) != 0) \
  { \
    RBUSLOG_ERROR("Error %d:%s running command " #CMD, err, strerror(err)); \
  } \
}
#define LOCK() ERROR_CHECK(pthread_mutex_lock(&gRetrier->mutexQueue))
#define UNLOCK() ERROR_CHECK(pthread_mutex_unlock(&gRetrier->mutexQueue))

typedef ad_retrier_t AsyncSubscribeRetrier_t;
static AsyncSubscribeRetrier_t gRetrierObj;
static AsyncSubscribeRetrier_t* const gRetrier = &gRetrierObj;
static pthread_once_t gRetrierOnce = PTHREAD_ONCE_INIT;
extern "C" ad_retrier_t* harness_ad_retrier(void) { return gRetrier; }
extern "C" { int ad_starts = 0; int ad_wakes = 0; }

/* stand-in for the worker thread */
static void* ad_worker(void* data)
{
    (void)data;
    LOCK();
    ad_starts++;
    while(gRetrier->isRunning)
    {
        pthread_cond_wait(&gRetrier->condItemAdded, &gRetrier->mutexQueue);
        ad_wakes++;
    }
    UNLOCK();
    return NULL;
}
#define AsyncSubscribeRetrier_threadFunc ad_worker

static void rbusAsyncSubscribeRetrier_Init(void)
{
    pthread_mutexattr_t mattrib;
    pthread_condattr_t cattrib;

    rtList_Create(&gRetrier->items);

    ERROR_CHECK(pthread_mutexattr_init(&mattrib));
    ERROR_CHECK(pthread_mutexattr_settype(&mattrib, PTHREAD_MUTEX_ERRORCHECK));
    ERROR_CHECK(pthread_mutex_init(&gRetrier->mutexQueue, &mattrib));
    ERROR_CHECK(pthread_mutexattr_destroy(&mattrib));

    ERROR_CHECK(pthread_condattr_init(&cattrib));
    ERROR_CHECK(pthread_condattr_setclock(&cattrib, CLOCK_MONOTONIC));
    ERROR_CHECK(pthread_cond_init(&gRetrier->condItemAdded, &cattrib));
    ERROR_CHECK(pthread_cond_init(&gRetrier->condItemDone, &cattrib));
    ERROR_CHECK(pthread_condattr_destroy(&cattrib));
}

#define INIT() ERROR_CHECK(pthread_once(&gRetrierOnce, rbusAsyncSubscribeRetrier_Init))

/* Called with mutexQueue held. */
static void rbusAsyncSubscribeRetrier_StartWorker()
{
    int err;
    if(gRetrier->isRunning || gRetrier->stopping)
        return; /* if stopping, the stopping thread restarts it for the queued items */
    gRetrier->isRunning = 1;
    gRetrier->stopWhenIdle = 0;
    err = pthread_create(&gRetrier->threadId, NULL, AsyncSubscribeRetrier_threadFunc, NULL);
    if(err != 0)
    {
        RBUSLOG_ERROR("Error %d:%s creating the async subscribe thread", err, strerror(err));
        gRetrier->isRunning = 0;
    }
}

#define rbusAsyncSubscribe_AddSubscription harness_rbusAsyncSubscribe_AddSubscription
extern "C" void rbusAsyncSubscribe_AddSubscription(rbusEventSubscription_t* subscription, rbusMessage payload)
{
    int rc;
    char tbuff[50];
    VERIFY_NULL(subscription);

    INIT();

    AsyncSubscription_t* item = (AsyncSubscription_t*)rt_malloc(sizeof(struct AsyncSubscription_t));

    rbusMessage_Retain(payload);

    item->handle = subscription->handle;
    item->subscription = subscription;
    item->payload = payload;
    item->nextWaitTime = 0;
    item->inFlight = 0;
    item->cancelled = 0;

    rtTime_Now(&item->startTime);
    item->nextRetryTime = item->startTime; /*set to now also so we do our first sub immediately*/

    RBUSLOG_INFO("%s %s", subscription->eventName, rtTime_ToString(&item->startTime, tbuff));

    LOCK();
    rtList_PushBack(gRetrier->items, item, NULL);
    rbusAsyncSubscribeRetrier_StartWorker();
    UNLOCK();

    //wake up worker thread so it can process new item
    rc = pthread_cond_signal(&gRetrier->condItemAdded);
    (void)rc;
}
