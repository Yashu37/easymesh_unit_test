/*
 * HANDLER: main of rtrouted (FIXED copy: -s bounded to RTMSG_MAX_LISTENING_SOCKETS, see fix 1)
 *
 * main() of src/rtmessage/rtrouted.c (CURRENT upstream rbus develop, fetched 2026-12-22) never returns until the router is stopped (daemon(), bind, select loop), so the part of it that works on
 * the arrays - the getopt_long loop that fills char const* socket_name[RTMSG_MAX_LISTENING_SOCKETS] (5 entries) and the loop that moves the first "unix" name to socket_name[0] - is copied
 * VERBATIM into mn_main_options(argc, argv, out) together with the local declarations and initial values it uses. Scaffolding (marked): optind = 0 (a fresh process), the results copied to *out
 * at the end, rtLog_SetLevel -> mn_rtLog_SetLevel (records), rtRouted_PrintHelp -> counting stub, gRoutes -> mn_gRoutes, and rtRouted_TrafficMonitorLog a stub with the real handler signature
 * (only its address is stored in the route). rtLogLevelFromString, rt_malloc, rtString_Copy, rtVector_PushBack and getopt_long are the real ones.
 */
#define MSG_ROUNDTRIP_TIME 1
#define rtLog_SetLevel mn_rtLog_SetLevel
#define gRoutes mn_gRoutes
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <unistd.h>
#include "common.h"
#include <rtError.h>
#include <rtLog.h>
#include <rtMemory.h>
#include <rtString.h>
#include <rtVector.h>
#include <rtrouteBase.h>

rtVector mn_gRoutes = NULL;
int mn_level_calls = 0, mn_last_level = -1, mn_help_calls = 0;
extern "C" void mn_rtLog_SetLevel(rtLogLevel level) { mn_level_calls++; mn_last_level = (int)level; }
static void rtRouted_PrintHelp() { mn_help_calls++; }
static rtError rtRouted_TrafficMonitorLog(rtConnectedClient* sender, rtMessageHeader* hdr, uint8_t const* buff, int n, rtSubscription* subscription)
{ (void)sender; (void)hdr; (void)buff; (void)n; (void)subscription; return RT_OK; }

extern "C" void
mn_main_options(int argc, char* argv[], mn_out_t* out)
{
  int c;
  int i;
  int run_in_foreground;
  int use_no_delay;
  char const* socket_name[RTMSG_MAX_LISTENING_SOCKETS];
  char const* config_file;
  char const* temp;
  int num_listeners = 0;
  rtRouteEntry* route;

  run_in_foreground = 0;
  use_no_delay = 1;
  config_file = "/etc/rtrouted.conf";

  optind = 0;   /* scaffolding: getopt state of a fresh process */

  while (1)
  {
    int option_index = 0;
    static struct option long_options[] =
    {
      {"foreground",  no_argument,        0, 'f'},
      {"no-delay",    no_argument,        0, 'd' },
      {"log-level",   required_argument,  0, 'l' },
      {"debug-route", no_argument,        0, 'r' },
      {"socket",      required_argument,  0, 's' },
      { "config",     required_argument,  0, 'c' },
      { "help",       no_argument,        0, 'h' },
      {0, 0, 0, 0}
    };

    c = getopt_long(argc, argv, "c:dfl:rhs:", long_options, &option_index);
    if (c == -1)
      break;

    switch (c)
    {
      case 'c':
        config_file = optarg;
        break;
      case 's':
        /* start fix 1 */
        if (num_listeners < RTMSG_MAX_LISTENING_SOCKETS)
          socket_name[num_listeners++] = optarg;
        else
          rtLog_Warn("too many -s options, ignoring %s (maximum %d)", optarg, RTMSG_MAX_LISTENING_SOCKETS);
        /* end fix 1 */
        break;
      case 'd':
        use_no_delay = 0;
        break;
      case 'f':
        run_in_foreground = 1;
        break;
      case 'l':
        rtLog_SetLevel(rtLogLevelFromString(optarg));
        break;
      case 'h':
        rtRouted_PrintHelp();
        break;
      case 'r':
      {
        route = (rtRouteEntry *)rt_malloc(sizeof(rtRouteEntry));
        route->subscription = NULL;
        route->message_handler = &rtRouted_TrafficMonitorLog;
        rtString_Copy(route->expression, ">", RTMSG_MAX_EXPRESSION_LEN);
        rtVector_PushBack(gRoutes, route);
      }
      case '?':
        break;
      default:
        fprintf(stderr, "?? getopt returned character code 0%o ??\n", c);
    }
  }
  /* Array manipulation for making unix socket as the first element of the socket_name array */
  for (i = 0; (num_listeners > 0 && i < num_listeners); i++)
  {
    if(!strncmp(socket_name[i], "unix", 4))
    {
      temp = socket_name[i];
      socket_name[i] = socket_name[0];
      socket_name[0] = temp;
      break;
    }
  }

  /* scaffolding: hand the results to the runner */
  out->num_listeners = num_listeners;
  for (i = 0; i < num_listeners && i < 8; i++)
    out->names[i] = socket_name[i];
  out->run_in_foreground = run_in_foreground;
  out->use_no_delay = use_no_delay;
  out->config_file = config_file;
}
