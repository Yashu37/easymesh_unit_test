/*
 * HANDLER: check_router (FIXED copy: a missing secure wrapper library no longer ends the process, a missing symbol releases the library handle)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-22) src/rtmessage/rtConnection.c: check_router. In the library it is inside #ifdef WITH_SPAKE2 (this build is
 * without it, so the library does not contain it); here the body is compiled unconditionally under the name ck_check_router. Changes: the one C++ cast on the dlsym result, the parameter type
 * struct _cr_conn* (the struct copy of cr_conn.h, same members as struct _rtConnection), and the scaffolding below.
 * Local arrays: remote_addr[128] (filled by the real rtSocketStorage_ToString with sizeof).
 * Scaffolding (belongs to the dynamic loader / other rows): dlopen / dlsym / dlerror / dlclose -> ck_ stand-ins that record the call and succeed or fail as the row says; the "v_secure_system" the
 * function obtains through dlsym is a stand-in that formats the command into ck_cmd and returns ck_ping_rc; rtConnection_ConnectAndRegister -> ck_ConnectAndRegister (records the arguments).
 */
#define dlopen ck_dlopen
#define dlsym ck_dlsym
#define dlerror ck_dlerror
#define dlclose ck_dlclose
#define rtConnection_ConnectAndRegister ck_ConnectAndRegister
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "common.h"
#include "cr_conn.h"
#include <rtError.h>
#include <rtLog.h>
#include <rtSocket.h>
#define RTLD_LAZY 1

int ck_lib = 1, ck_sym = 1, ck_ping_rc = 0;
int ck_open_calls = 0, ck_sym_calls = 0, ck_close_calls = 0, ck_ping_calls = 0, ck_reconnect_calls = 0;
char ck_open_path[256], ck_cmd[512];
void *ck_reconnect_time_ptr = NULL, *ck_reconnect_con = NULL;
static int ck_handle_obj;
static const char *ck_err_msg = NULL;   /* like the real dlerror(): the last error, returned once and then cleared */
extern "C" void *ck_dlopen(const char *path, int flags)
{
  (void)flags; ck_open_calls++; snprintf(ck_open_path, sizeof ck_open_path, "%s", path ? path : "(null)");
  if (ck_lib) { ck_err_msg = NULL; return (void *)&ck_handle_obj; }
  ck_err_msg = "ck: libsecure_wrapper.so: cannot open shared object file";
  return NULL;
}
extern "C" char *ck_dlerror(void) { const char *m = ck_err_msg; ck_err_msg = NULL; return (char *)m; }
extern "C" int ck_dlclose(void *h) { (void)h; ck_close_calls++; return 0; }
static int ck_v_secure_system(const char *format, ...)
{
  va_list ap; va_start(ap, format); vsnprintf(ck_cmd, sizeof ck_cmd, format, ap); va_end(ap); ck_ping_calls++; return ck_ping_rc;
}
extern "C" void *ck_dlsym(void *h, const char *name)
{
  (void)h; ck_sym_calls++;
  if (!ck_sym || strcmp(name, "v_secure_system") != 0) { ck_err_msg = "ck: symbol not found"; return NULL; }
  ck_err_msg = NULL;
  return (void *)&ck_v_secure_system;
}
static rtError ck_ConnectAndRegister(struct _cr_conn* con, rtTime_t* t) { ck_reconnect_calls++; ck_reconnect_con = con; ck_reconnect_time_ptr = t; return RT_OK; }

extern "C" void check_router_unused_marker(void) {}

extern "C" void ck_check_router(struct _cr_conn* con)
{
  char remote_addr[128] = {0};
  uint16_t remote_port = 0;
  int x;
  void *handle;
  char *error;
  int (*fptr)(const char *format, ...);

  if (!con)
    return;

  rtSocketStorage_ToString(&con->remote_endpoint, remote_addr, sizeof(remote_addr), &remote_port);
  rtLog_Info("remote addr is %s \n",remote_addr);
  if(remote_addr != NULL)
  {
    handle = dlopen ("/usr/lib/libsecure_wrapper.so", RTLD_LAZY);
    if (!handle)
    {
      fputs (dlerror(), stderr);
      /* start fix 1 */
      return;
      /* end fix 1 */
    }
    fptr = (int (*)(const char *format, ...))dlsym(handle, "v_secure_system");
    error = dlerror();
    if (error != NULL)
    {
      printf( "!!! %s\n", error );
      /* start fix 2 */
      dlclose(handle);
      /* end fix 2 */
      return;
    }
    x=(*fptr)("ping -c 1 %s > /dev/null",remote_addr);
    if(x != 0)
    {
      rtLog_Info("reconnecting from reader thread \n");
      rtConnection_ConnectAndRegister(con, &con->reader_reconnect_time);
    }
    dlclose(handle);
   }
}
