/*
 * HANDLER: _rtConnection_ReadAndDropBytes (ORIGINAL, crash reproducer: no fix applied)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rtmessage/rtConnection.c:1545 (static there, made extern "C").
 * Local arrays: uint8_t buff[512] (recv target, at most 512 bytes per call) and fd_set read_fds (FD_ZERO + FD_SET(fd, &read_fds), never used afterwards).
 * Scaffolding: rtLog_Error is a variadic no-op function; rtStrError, rtErrorFromErrno, recv and FD_SET / FD_ZERO are the real ones.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/select.h>
#include <sys/socket.h>
#include "common.h"
#include <rtError.h>

#undef rtLog_Error
static void harness_log(const char* format, ...) { (void)format; }
#define rtLog_Error(...) harness_log(__VA_ARGS__)

extern "C" rtError
_rtConnection_ReadAndDropBytes(int fd, unsigned int bytes_to_read)
{
  uint8_t buff[512];

  while (0 < bytes_to_read)
  {
    fd_set read_fds;
    FD_ZERO(&read_fds);
    FD_SET(fd, &read_fds);

    ssize_t n = recv(fd, buff, (sizeof(buff) > bytes_to_read ? bytes_to_read : sizeof(buff)), MSG_NOSIGNAL);
    if (n == 0)
    {
      rtLog_Error("Failed to read error : %s", rtStrError(rtErrorFromErrno(ENOTCONN)));
      return rtErrorFromErrno(ENOTCONN);
    }

    if (n == -1)
    {
      if (errno == EINTR)
        continue;
      rtError e = rtErrorFromErrno(errno);
      rtLog_Error("failed to read from fd %d. %s", fd, rtStrError(e));
      return e;
    }
    bytes_to_read -= n;
  }
  return RT_OK;
}
