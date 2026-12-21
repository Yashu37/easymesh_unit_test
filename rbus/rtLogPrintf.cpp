/*
 * HANDLER: rtLogPrintf (FIXED copy: NULL format, see fix 1)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rtmessage/rtLog.c:248 (renamed lp_rtLogPrintf so it does not interpose the library's own
 * logger), together with the file statics it reads (sLogHandler, sLevel, sOption: as in the default build, ENABLE_RDKLOGGER OFF), rtTrimPath (rtLog.c:196) and rtThreadGetCurrentId
 * (rtLog.c:301), all verbatim. Local array: char buff[RT_LOG_BUFFER_SIZE] (1024), filled by vsnprintf(buff, 1023, ...).
 * Scaffolding only: lp_set_handler / lp_set_level set the copies of the statics (the library's rtLogSetLogHandler / rtLog_SetLevel would set the library's own). rtLogLevelToString is the real one.
 */
#define rtLogPrintf lp_rtLogPrintf
#define rtThreadGetCurrentId lp_rtThreadGetCurrentId
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <stdint.h>
#include <sys/time.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <pthread.h>
#include <inttypes.h>
#include "common.h"

#define RT_LOG_BUFFER_SIZE    1024
#define MODULE_BUFFER_SIZE    64

static rtLogHandler sLogHandler = NULL;
static rtLogLevel sLevel = RT_LOG_WARN;
rtThreadId rtThreadGetCurrentId();

extern "C" void lp_set_handler(rtLogHandler h) { sLogHandler = h; }
extern "C" void lp_set_level(rtLogLevel l) { sLevel = l; }

static const char* rtTrimPath(const char* s)
{
  if (!s)
    return s;

  const char* t = strrchr(s, (int) '/');
  if (t) t++;

  if (!t) t = s;

  return t;
}

extern "C" void rtLogPrintf(rtLogLevel level, const char* mod, const char* file, int line, const char* format, ...)
{

  size_t n = 0;
  char buff[RT_LOG_BUFFER_SIZE] = {0};

  const char* path = rtTrimPath(file);

  rtThreadId threadId = rtThreadGetCurrentId();

  /* start fix 1 */
  if (!format)
    format = "";   /* a NULL format went straight to vsnprintf (SEGV): log an empty message instead */
  /* end fix 1 */

  va_list args;

  va_start(args, format);
  n = vsnprintf(buff, (RT_LOG_BUFFER_SIZE - 1), format, args);
  va_end(args);

  if (n > (RT_LOG_BUFFER_SIZE - 1))
  {
    buff[RT_LOG_BUFFER_SIZE - 4] = '.';
    buff[RT_LOG_BUFFER_SIZE - 3] = '.';
    buff[RT_LOG_BUFFER_SIZE - 2] = '.';
  }
  buff[RT_LOG_BUFFER_SIZE - 1] = '\0';

  if (NULL != sLogHandler)
  {
    sLogHandler(level, "", 0, threadId, buff);
  }
  else
  {
    struct timeval tv;
    struct tm* lt;

    if (level < sLevel)
      return;
    gettimeofday(&tv, NULL);
    lt = localtime(&tv.tv_sec);

    printf("%.2d:%.2d:%.2d.%.6lld  %-10s %5s %s:%d -- Thread-%" RT_THREADID_FMT ": %s\n",
        lt->tm_hour, lt->tm_min, lt->tm_sec, (long long int)tv.tv_usec, mod,
        rtLogLevelToString(level), path, line, threadId, buff);
  }
}

rtThreadId rtThreadGetCurrentId()
{
  return syscall(__NR_gettid);
}
