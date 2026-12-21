/*
 * HANDLER: rbusAsyncSubscribeRetrier_DetermineNextSendTime (fixes 1-3 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rbus/rbus_asyncsubscribe.c:137 (static there, made extern "C").
 * Local array: char tbuff[200], filled by rtTime_ToString(&time, tbuff) in the RBUSLOG_DEBUG / RBUSLOG_INFO calls.
 * Scaffolding: gRetrierObj / gRetrier = the retrier struct of rbus_asyncsubscribe.c (only `items` is used by this function; the runner fills it through harness_retrier_items()),
 * AsyncSubscription_t = the layout in common.h (pointer members as void*; the function reads only nextRetryTime), RBUS_SUBSCRIBE_MAXWAIT = 60000 as in rbus_handle.h.
 * RBUSLOG_* are variadic no-op FUNCTIONS (the real rtLog_*Print are functions too), so their arguments - the rtTime_ToString(...) calls that write tbuff - ARE evaluated exactly as in
 * the library. rtTime_ToString is the verbatim copy of src/rtmessage/rtTime.c:121 below, renamed harness_rtTime_ToString, so a fix inside it belongs to the function under test.
 * rtTime_Now / rtTime_Later / rtTime_Compare / rtTime_Elapsed and rtList_* are the real ones from librtMessage.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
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

typedef struct AsyncSubscribeRetrier_t
{
    rtList items;
    pthread_cond_t condItemAdded;
    pthread_cond_t condItemDone;
    pthread_mutex_t mutexQueue;
    int isRunning;
    int stopping;
    int stopWhenIdle;
    pthread_t threadId;
} AsyncSubscribeRetrier_t;
static AsyncSubscribeRetrier_t gRetrierObj;
static AsyncSubscribeRetrier_t* const gRetrier = &gRetrierObj;
extern "C" rtList* harness_retrier_items(void) { return &gRetrier->items; }

/* --- copied verbatim from src/rtmessage/rtTime.c:121 (renamed) --- */
#define rtTime_ToString harness_rtTime_ToString
extern "C" const char* rtTime_ToString(const rtTime_t* tm, char* buffer)
{
    /*localtime may not be thread safe*/
    struct tm* lt = localtime(&tm->tv_sec);

    /* start fix 1 */
    if(!lt)
    {
        /* tv_sec out of the range localtime can convert: do not dereference NULL */
        snprintf(buffer, 40, "??:??:??.%.6ld", tm->tv_nsec / 1000);
        return buffer;
    }
    /* end fix 1 */

    sprintf(buffer, "%.2d:%.2d:%.2d.%.6ld",
        lt->tm_hour, lt->tm_min, lt->tm_sec, tm->tv_nsec / 1000);

    return buffer;
}

/* --- copied verbatim from rbus_asyncsubscribe.c:137 --- */
extern "C" int rbusAsyncSubscribeRetrier_DetermineNextSendTime(rtTime_t* nextSendTime)
{
    rtTime_t now;
    rtListItem li;
    char tbuff[200];

    /* start fix 3 */
    if(!nextSendTime)
        return 0;
    /* end fix 3 */

    //find the earliest nextRetryTime using nextSendTime to compare and store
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
        /* start fix 2 */
        if(!item)
        {
            rtListItem_GetNext(li, &li);
            continue;
        }
        /* end fix 2 */
        RBUSLOG_INFO("item=%s", rtTime_ToString(&item->nextRetryTime, tbuff));

        if(rtTime_Compare(&item->nextRetryTime, nextSendTime) < 0)
        {
          *nextSendTime = item->nextRetryTime;
        }

        rtListItem_GetNext(li, &li);
     }

    //if nextSendTime is past due, return 1 so the caller knows to send requests now
    if(rtTime_Compare(nextSendTime, &now) <= 0)
    {
        RBUSLOG_INFO("subs past due");
        return 1;
    }

#if 0
    //add a second to avoid doing a cond_timedwait for less then a second
    //this will essentially batch all items due between now and this next time
    rtTime_Later(nextSendTime, 1000, nextSendTime);
#endif
    RBUSLOG_INFO("subs due in %d miliseconds nextSendTime=%s",
                rtTime_Elapsed(&now, nextSendTime), 
                rtTime_ToString(nextSendTime, tbuff));

    return 0;//meaning there's nothing past due currently
}
