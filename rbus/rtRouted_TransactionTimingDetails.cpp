/*
 * HANDLER: rtRouted_TransactionTimingDetails (FIXED copy: topic / reply_topic printed bounded to their 256 bytes, see fixes 1 and 2)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-23) src/rtmessage/rtrouted.c: rtRouted_TransactionTimingDetails (static there, inside #if MSG_ROUNDTRIP_TIME; here
 * extern "C" and renamed tt_rtRouted_TransactionTimingDetails). Local array: char time_buff[64] (filled by the real rtTime_ToString, a sprintf of "hh:mm:ss.uuuuuu" with no length limit).
 * Scaffolding: rtTime_Now -> tt_rtTime_Now and time -> tt_time (a fake monotonic uptime and wall clock, tt_uptime_sec / tt_now_sec, so the converted times are predictable); rtLogPrintf (which rtLog_Info
 * expands to) -> tt_rtLogPrintf, which records each formatted line in tt_lines. rtTime_ToString, rtMessageHeader and everything else are the real ones (librtMessage, rtMessageHeader.h).
 */
#define MSG_ROUNDTRIP_TIME 1
#define rtLogPrintf tt_rtLogPrintf
#define rtTime_Now tt_rtTime_Now
#define rtRouted_TransactionTimingDetails tt_rtRouted_TransactionTimingDetails
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <stdint.h>
#include "common.h"
#include <rtLog.h>
#include <rtTime.h>
#include <rtMessageHeader.h>

long long tt_now_sec = 1700000000LL, tt_uptime_sec = 100000LL;
std::vector<std::string> tt_lines;
extern "C" rtTime_t* tt_rtTime_Now(rtTime_t* t) { t->tv_sec = (time_t)tt_uptime_sec; t->tv_nsec = 0; return t; }
static time_t tt_time(time_t* p) { time_t v = (time_t)tt_now_sec; if (p) *p = v; return v; }
#define time tt_time
extern "C" void tt_rtLogPrintf(rtLogLevel level, const char* pModule, const char* file, int line, const char* format, ...)
{
  (void)level; (void)pModule; (void)file; (void)line;
  char msg[8192]; va_list ap; va_start(ap, format); vsnprintf(msg, sizeof(msg), format, ap); va_end(ap);
  tt_lines.push_back(msg);
}

extern "C" void
rtRouted_TransactionTimingDetails(const rtMessageHeader* header_details)
{
  char time_buff[64] = {0};
  rtTime_t timestamp = {0};
  time_t boottime = 0;
  rtTime_t uptime = {0};

  if (!header_details)
      return;

  rtTime_Now(&uptime);
  boottime = time(NULL) - uptime.tv_sec; /* To calculate actual boot time of the device
                                            time(NULL) - Time since Epoch time(1st Jan 1970)
                                            uptime.tv_sec - Time since boot of device */
  rtLog_Info("=======================================================================");
  /* T* fields are stored as nanoseconds since boot. Convert to wall-clock time. */
  timestamp.tv_sec = (time_t)(header_details->T1 / 1000000000LL) + boottime;
  timestamp.tv_nsec = (long)(header_details->T1 % 1000000000LL);
  rtTime_ToString(&timestamp, time_buff);
  /* start fix 1 */
  rtLog_Info("Consumer : %.*s", (int)sizeof(header_details->topic), header_details->topic);
  /* end fix 1 */
  /* start fix 2 */
  rtLog_Info("Provider : %.*s", (int)sizeof(header_details->reply_topic), header_details->reply_topic);
  /* end fix 2 */
  rtLog_Info("Time at which consumer sends the request to daemon     : %s", time_buff);
  memset(time_buff, 0, sizeof(time_buff));

  timestamp.tv_sec = (time_t)(header_details->T2 / 1000000000LL) + boottime;
  timestamp.tv_nsec = (long)(header_details->T2 % 1000000000LL);
  rtTime_ToString(&timestamp, time_buff);
  rtLog_Info("Time at which daemon receives the message from consumer: %s", time_buff);
  memset(time_buff, 0, sizeof(time_buff));

  timestamp.tv_sec = (time_t)(header_details->T3 / 1000000000LL) + boottime;
  timestamp.tv_nsec = (long)(header_details->T3 % 1000000000LL);
  rtTime_ToString(&timestamp, time_buff);
  rtLog_Info("Time at which daemon writes to provider socket         : %s", time_buff);
  memset(time_buff, 0, sizeof(time_buff));

  timestamp.tv_sec = (time_t)(header_details->T4 / 1000000000LL) + boottime;
  timestamp.tv_nsec = (long)(header_details->T4 % 1000000000LL);
  rtTime_ToString(&timestamp, time_buff);
  rtLog_Info("Time at which provider sends back the response         : %s", time_buff);
  memset(time_buff, 0, sizeof(time_buff));

  timestamp.tv_sec = (time_t)(header_details->T5 / 1000000000LL) + boottime;
  timestamp.tv_nsec = (long)(header_details->T5 % 1000000000LL);
  rtTime_ToString(&timestamp, time_buff);
  rtLog_Info("Time at which daemon received the response             : %s", time_buff);
  uint64_t delta_ns;
  int negative = 0;

  if (header_details->T5 >= header_details->T1)
  {
      delta_ns = header_details->T5 - header_details->T1;
      negative = 0;
  }
  else
  {
      delta_ns = header_details->T1 - header_details->T5;
      negative = 1;
  }

  long long sec = (long long)(delta_ns / 1000000000ULL);
  long long nsec = (long long)(delta_ns % 1000000000ULL);

  if (negative)
      rtLog_Info("Total duration           : -%lld.%09lld seconds", sec, nsec);
  else
      rtLog_Info("Total duration           : %lld.%09lld seconds", sec, nsec);
  rtLog_Info("=======================================================================");
}
