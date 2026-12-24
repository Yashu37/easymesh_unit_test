/*
 * HANDLER: main of rtsub (FIXED copy: argc < 1 no longer reads argv[-1], see fix 1)
 *
 * main() of src/rtmessage/rtsub.c (CURRENT upstream rbus develop, fetched 2026-12-23) never returns until the router connection ends (rtConnection_Dispatch loop), so the part that handles the command line is
 * copied VERBATIM into ts_main_options(argc, argv): the local declarations, the getopt_long loop with its static struct option long_options[3] (and static int dump_payload), the "no subscription supplied" check and
 * the three calls that use the command line (rtLog_SetLevel, rtConnection_Create with the router, rtConnection_AddListener with argv[argc-1]). The dispatch loop and rtConnection_Destroy are left out.
 * Scaffolding (marked): optind (the getopt state of a fresh process: 1, or 0 to force the re-initialisation a new process does); exit -> ts_exit, which throws instead of ending the test process; rtLog_SetLevel / rtConnection_Create / rtConnection_AddListener ->
 * stand-ins that record what they were given (the router string and a copy of the subscription expression); on_message is an empty stub (its body is a different row). getopt_long is the real glibc one.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <unistd.h>
#include "common.h"
#include <rtError.h>
#include <rtLog.h>
#include <rtMessage.h>
#include <rtConnection.h>

#define exit ts_exit
#define rtLog_SetLevel ts_rtLog_SetLevel
#define rtConnection_Create ts_rtConnection_Create
#define rtConnection_AddListener ts_rtConnection_AddListener

std::string ts_router, ts_expr; int ts_dump = 0, ts_expr_set = 0, ts_level_calls = 0, ts_exit_code = -1; std::string ts_stdout_text;
[[noreturn]] void ts_exit(int code) { ts_exit_code = code; throw ts_exit_exc{code}; }
static void ts_rtLog_SetLevel(rtLogLevel level) { (void)level; ts_level_calls++; }
static rtError ts_rtConnection_Create(rtConnection* con, char const* application_name, char const* router_config) { (void)con; (void)application_name; ts_router = router_config; return RT_OK; }
static rtError ts_rtConnection_AddListener(rtConnection con, char const* expression, void (*callback)(rtMessageHeader const*, rtMessage, void*), void* closure)
{ (void)con; (void)callback; (void)closure; ts_expr = expression; ts_expr_set = 1; return RT_OK; }

static int dump_payload = 0;

static void on_message(rtMessageHeader const* hdr, rtMessage m, void* closure) { (void)hdr; (void)m; (void)closure; }   /* scaffolding stub */

extern "C" void ts_main_options(int argc, char* argv[])
{
  int c;
  rtError err;
  rtConnection con;
  (void)err;

  char const* router = RTMSG_DEFAULT_ROUTER_LOCATION;

  optind = (argc < 1) ? 1 : 0;   /* scaffolding: getopt state of a fresh process: optind starts at 1, and glibc getopt returns -1 at once (leaving optind alone) when argc < 1; for argc >= 1 optind = 0 only forces the re-initialisation a new process has */
  dump_payload = 0;

  while (1)
  {
    int option_index = 0;
    static struct option long_options[] = 

    {
      { "router", required_argument, 0, 'r' },
      { "verbose", no_argument, 0, 'v' },
      { 0, 0, 0, 0 }
    };

    c = getopt_long(argc, argv, "r:v", long_options, &option_index);
    if (c == -1)
      break;

    switch (c)
    {
      case 'r':
        router = optarg;
        break;
      case 'v':
        dump_payload = 1;
        break;
      case '?':
        break;
      default:
        fprintf(stderr, "?? getopt returne character code 0%o ??\n", c);
    }
  }

  /* start fix 1 */
  if (argc <= optind)
  /* end fix 1 */
  {
    printf("no subscription supplied\n");
    exit(0);
  }

  rtLog_SetLevel(RT_LOG_WARN);
  rtConnection_Create(&con, "rtsub", router);
  rtConnection_AddListener(con, argv[argc-1], on_message, NULL);

  ts_dump = dump_payload;   /* scaffolding: hand the result to the runner */
}
