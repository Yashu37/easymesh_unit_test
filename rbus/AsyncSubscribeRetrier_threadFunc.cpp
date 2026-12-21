/*
 * HANDLER: AsyncSubscribeRetrier_threadFunc (ORIGINAL)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rbus/rbus_asyncsubscribe.c:342 (static there, made extern "C").
 * Local array: char tbuff[200] in the timedwait log, filled by rtTime_ToString(&nextSendTime, tbuff).
 * The worker really runs on a pthread in the harness, on the retrier struct below (gRetrierObj, layout of rbus_asyncsubscribe.c, in common.h as tf_retrier_t).
 * Scaffolding / stand-ins (all static in this file):
 *  - rbusAsyncSubscribeRetrier_SendSubscriptionRequests: counts the call (tf_sends) and, taking the queue lock as the real one does, either removes every due item from the queue
 *    (tf_send_mode 0, the item is a runner object, it is not freed) or moves it 30 s into the future (tf_send_mode 1). The real one needs a broker (rbus_subscribeToEventTimeout).
 *  - rbusAsyncSubscribeRetrier_DetermineNextSendTime: the verbatim function of rbus_asyncsubscribe.c:137 in its FIXED form (fixes 1-3 of the earlier harness
 *    rbusAsyncSubscribeRetrier_DetermineNextSendTime, tracker #69-#71), with its rtTime_ToString copy (tf_rtTime_ToString), so this function is judged on its own code.
 *  - RBUSLOG_* are variadic no-op functions (their arguments, including rtTime_ToString(..., tbuff), are evaluated as in the library).
 * rtTime_*, rtList_*, pthread_* are the real ones.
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

#define RBUS_SUBSCRIBE_MAXWAIT   60000
static void harness_log(const char* format, ...) { (void)format; }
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

typedef tf_retrier_t AsyncSubscribeRetrier_t;
static AsyncSubscribeRetrier_t gRetrierObj;
static AsyncSubscribeRetrier_t* const gRetrier = &gRetrierObj;
extern "C" tf_retrier_t* harness_tf_retrier(void) { return gRetrier; }
extern "C" { int tf_sends = 0; int tf_send_mode = 0; int tf_sent_locked = 0; }

static const char* tf_rtTime_ToString(const rtTime_t* tm, char* buffer)
{
    struct tm* lt = localtime(&tm->tv_sec);
    if(!lt)
    {
        snprintf(buffer, 40, "??:??:??.%.6ld", tm->tv_nsec / 1000);
        return buffer;
    }
    sprintf(buffer, "%.2d:%.2d:%.2d.%.6ld",
        lt->tm_hour, lt->tm_min, lt->tm_sec, tm->tv_nsec / 1000);
    return buffer;
}
#define rtTime_ToString tf_rtTime_ToString

#define rbusAsyncSubscribeRetrier_DetermineNextSendTime tf_DetermineNextSendTime   /* common.h declares the earlier harness function with this name */
static int rbusAsyncSubscribeRetrier_DetermineNextSendTime(rtTime_t* nextSendTime)
{
    rtTime_t now;
    rtListItem li;
    char tbuff[200];

    if(!nextSendTime)
        return 0;

    rtTime_Now(&now);
    rtTime_Later(&now, RBUS_SUBSCRIBE_MAXWAIT + 1000, nextSendTime);

    RBUSLOG_DEBUG("now=%s", rtTime_ToString(&now, tbuff));

    rtList_GetFront(gRetrier->items, &li);

    if(!li)
    {
        return 0;
    }

    while(li)
    {
        AsyncSubscription_t* item;
        rtListItem_GetData(li, (void**)&item);
        if(!item)
        {
            rtListItem_GetNext(li, &li);
            continue;
        }
        RBUSLOG_INFO("item=%s", rtTime_ToString(&item->nextRetryTime, tbuff));

        if(rtTime_Compare(&item->nextRetryTime, nextSendTime) < 0)
        {
          *nextSendTime = item->nextRetryTime;
        }

        rtListItem_GetNext(li, &li);
     }

    if(rtTime_Compare(nextSendTime, &now) <= 0)
    {
        RBUSLOG_INFO("subs past due");
        return 1;
    }

    RBUSLOG_INFO("subs due in %d miliseconds nextSendTime=%s",
                rtTime_Elapsed(&now, nextSendTime), 
                rtTime_ToString(nextSendTime, tbuff));

    return 0;//meaning there's nothing past due currently
}

static void rbusAsyncSubscribeRetrier_SendSubscriptionRequests()
{
    rtListItem li, next;
    rtTime_t now;
    rtTime_Now(&now);
    /* the real function is called with the queue unlocked: record a call made with it held (the worker's own try-lock fails with EBUSY) */
    if(pthread_mutex_trylock(&gRetrier->mutexQueue) == EBUSY) tf_sent_locked++; else pthread_mutex_unlock(&gRetrier->mutexQueue);
    LOCK();
    tf_sends++;
    rtList_GetFront(gRetrier->items, &li);
    while(li)
    {
        AsyncSubscription_t* item = NULL;
        rtListItem_GetData(li, (void**)&item);
        rtListItem_GetNext(li, &next);
        if(item && rtTime_Compare(&item->nextRetryTime, &now) <= 0)
        {
            if(tf_send_mode == 0)
                rtList_RemoveItem(gRetrier->items, li, NULL);
            else
                rtTime_Later(&now, 30000, &item->nextRetryTime);
        }
        li = next;
    }
    UNLOCK();
}

/* --- copied verbatim from rbus_asyncsubscribe.c:342 --- */
extern "C" void* AsyncSubscribeRetrier_threadFunc(void* data)
{
    (void)data;
    LOCK();
    while(gRetrier->isRunning)
    {
        rtTime_t nextSendTime;

        while(rbusAsyncSubscribeRetrier_DetermineNextSendTime(&nextSendTime))
        {
            UNLOCK();
            rbusAsyncSubscribeRetrier_SendSubscriptionRequests();
            LOCK();
        }

        /* if another thread is already stopping (joining) the worker, leave it to that thread */
        if(gRetrier->stopWhenIdle && gRetrier->isRunning && !gRetrier->stopping)
        {
            size_t size;
            rtList_GetSize(gRetrier->items, &size);
            if(size == 0)
            {
                /* a handle was closed from this thread's callback, so no other thread
                   can join it; stop here and let the thread clean itself up */
                gRetrier->isRunning = 0;
                gRetrier->stopWhenIdle = 0;
                ERROR_CHECK(pthread_detach(pthread_self()));
                break;
            }
        }

        if(gRetrier->isRunning)
        {
            char tbuff[200];
            rtTimespec_t ts;
            int err;

            RBUSLOG_DEBUG("timedwait until %s", rtTime_ToString(&nextSendTime, tbuff));
 
            err = pthread_cond_timedwait(&gRetrier->condItemAdded,
                                         &gRetrier->mutexQueue,
                                         rtTime_ToTimespec(&nextSendTime, &ts));
            if(err != 0 && err != ETIMEDOUT)
            {
                RBUSLOG_ERROR("Error %d:%s running command pthread_cond_timedwait", err, strerror(err));
            }

            RBUSLOG_DEBUG("waked up");
            //either we timed out or a new subscription was added
            //in either case, loop back to top and things will get handled properly
        }
    }
    UNLOCK();
    return NULL;
}
