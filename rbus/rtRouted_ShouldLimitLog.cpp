/*
 * HANDLER: rtRouted_ShouldLimitLog (FIXED copy: NULL expression, see fix 1)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-22) src/rtmessage/rtrouted.c: rtRouted_ShouldLimitLog (static there, made extern "C" and renamed
 * sl_rtRouted_ShouldLimitLog). Arrays: function-static char storedTopicExp[RTMSG_MAX_EXPRESSION_LEN] (128), written by snprintf(storedTopicExp, RTMSG_MAX_EXPRESSION_LEN - 1, "%s", ...), and the
 * static rtTime_t storedTime.
 * Scaffolding: rtTime_Now is replaced by sl_rtTime_Now, a fake clock (sl_clock_ms) so the 60 second window can be tested; rtTime_Elapsed (the real librtMessage one, int milliseconds)
 * and strncmp / snprintf are real.
 */
#define rtTime_Now sl_rtTime_Now
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "common.h"
#include <rtError.h>
#include <rtTime.h>
#include <rtrouteBase.h>

long long sl_clock_ms = 0;
extern "C" rtTime_t* sl_rtTime_Now(rtTime_t* result)
{
  result->tv_sec = (time_t)(sl_clock_ms / 1000);
  result->tv_nsec = (long)((sl_clock_ms % 1000) * 1000000LL);
  return result;
}

extern "C" bool
sl_rtRouted_ShouldLimitLog(char const* pTopicExpression)
{
  static const int LOGGING_TIMELIMIT_DUP_ENTRY = 60000; /* 60s interval */
  static char storedTopicExp[RTMSG_MAX_EXPRESSION_LEN] = "";
  static rtTime_t storedTime = {0};
  rtTime_t currentTime = {0};

  /* start fix 1 */
  if (!pTopicExpression)
    return true;   /* nothing to compare or remember: do not suppress the log line (strncmp read the NULL pointer) */
  /* end fix 1 */

  if (strncmp(storedTopicExp, pTopicExpression, RTMSG_MAX_EXPRESSION_LEN) == 0)
  {
    int timeDiff = -2;
    rtTime_Now(&currentTime);
    timeDiff = rtTime_Elapsed (&storedTime, &currentTime);

    if (timeDiff >= LOGGING_TIMELIMIT_DUP_ENTRY)
    {
      rtTime_Now(&storedTime);
      return true;
    }

    return false;
  }
  else
  {
    rtTime_Now(&storedTime);
    snprintf(storedTopicExp, RTMSG_MAX_EXPRESSION_LEN - 1, "%s", pTopicExpression);
    return true;
  }
}
