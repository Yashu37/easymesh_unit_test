/*
 * HANDLER: rbus_log_handler
 * Source : rbus utils/rbuscli/rbuscli.c, lines 568-593 (develop @ 1cd3abd).
 * The function body below is copied VERBATIM, no fixes.  Only scaffolding added: the file-static runSteps counter (rbuscli.c line 48) and the
 * g_logLevel global (rbuscli.c line 68; the runner sets it per case through set_log_level_for_test).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "common.h"

extern "C" {
#include "rtTime.h"
}

static int runSteps = __LINE__;
rbusLogLevel_t g_logLevel = RBUS_LOG_WARN;

void set_log_level_for_test(int lvl) { g_logLevel = (rbusLogLevel_t)lvl; }

void rbus_log_handler(
    rbusLogLevel level,
    const char* file,
    int line,
    int threadId,
    char* message)
{
    rtTime_t tm;
    char tbuff[50];
    rtTime_Now(&tm);
    const char* slevel = "";
    runSteps = __LINE__;

    if(level < g_logLevel)
        return;

    switch(level)
    {
    case RBUS_LOG_DEBUG:    slevel = "DEBUG";   break;
    case RBUS_LOG_INFO:     slevel = "INFO";    break;
    case RBUS_LOG_WARN:     slevel = "WARN";    break;
    case RBUS_LOG_ERROR:    slevel = "ERROR";   break;
    case RBUS_LOG_FATAL:    slevel = "FATAL";   break;
    }
    printf("%s %5s %s:%d -- Thread-%d: %s \r\n", rtTime_ToString(&tm, tbuff), slevel, file, line, threadId, message);
}
