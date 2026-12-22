/*
 * HANDLER: rtSocketStorage_FromString (FIXED copy: NULL ss / addr, see fix 1)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-22) src/rtmessage/rtSocket.c: rtSocketStorage_FromString (:163), with the helpers it calls,
 * rtSocket_IsNumeric (:36), rtSocket_InterfaceNameToAddress (:56) and rtSocketStorage_ParsePort (:94), also verbatim. All four are renamed fs_* so they do not interpose the library's own
 * (older) copies - the library the harness links still has the pre-fix rtString_Copy(ip, ..., p - addr - 6 + 1) host copy that overflows ip[128]; upstream develop replaced it with the
 * ipLength check + memcpy that is tested here.
 * Local arrays: char ip[128] (host part) and char temp[64] (address of the interface the host names). Scaffolding: none - rtString_Copy, rtLog_*, inet_pton, ioctl are the real ones, and
 * the interface lookups use the real "lo" interface of the machine running the tests.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <unistd.h>
#include <sys/un.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <sys/stat.h>
#include "common.h"
#include <rtError.h>
#include <rtLog.h>
#include <rtString.h>

#define rtSocket_IsNumeric fs_rtSocket_IsNumeric
#define rtSocket_InterfaceNameToAddress fs_rtSocket_InterfaceNameToAddress
#define rtSocketStorage_ParsePort fs_rtSocketStorage_ParsePort
#define rtSocketStorage_FromString fs_rtSocketStorage_FromString

extern "C" int
rtSocket_IsNumeric(char const* s)
{
  int i;
  int n;

  if (!s) return 0;

  for (i = 0, n = strlen(s); i < n; ++i)
  {
    if (!isdigit(s[0]) && s[i] != '.')
      return 0;
  }

  return 1;
}

extern "C" rtError
rtSocket_InterfaceNameToAddress(char const* s, char* t, int n)
{
  int                 ret;
  struct ifreq        req;
  int                 soc;
  struct sockaddr_in* sin;

  soc = socket(AF_INET, SOCK_DGRAM, 0);
  if (soc == -1)
    return rtErrorFromErrno(errno);

  memset(&req, 0, sizeof(req));
  req.ifr_addr.sa_family = AF_INET;
  rtString_Copy(req.ifr_name, s, IFNAMSIZ);

  ret = ioctl(soc, SIOCGIFADDR, &req);
  if (ret)
  {
    close(soc);
    return rtErrorFromErrno(errno);
  }

  close(soc);

  sin = (struct sockaddr_in *) &req.ifr_addr;
  rtString_Copy(t, inet_ntoa(sin->sin_addr), n);
  return RT_OK;
}

extern "C" rtError
rtSocketStorage_ParsePort(char const* s, uint16_t* port)
{
  char const* p = strrchr(s, ':');
  if (!p)
  {
    rtLog_Error("failed to parse port from address:%s", s);
    return RT_ERROR_INVALID_ARG;
  }

  *port = (uint16_t) strtol(p + 1, NULL, 10);
  return RT_OK;
}

extern "C" rtError
rtSocketStorage_FromString(struct sockaddr_storage* ss, char const* addr)
{
  int ret = 0;
  uint16_t port = 0;
  char ip[128];
  rtError err;
  struct sockaddr_in* v4;
  struct sockaddr_in6* v6;
  size_t ipLength;

  /* start fix 1 */
  if (!ss || !addr)
    return RT_ERROR_INVALID_ARG;   /* addr went to strncmp and ss was written without a check */
  /* end fix 1 */

  memset(ip, 0, sizeof(ip));

  if (strncmp(addr, "unix://", 7) == 0)
  {
    struct sockaddr_un* un = (struct sockaddr_un*) ss;
    un->sun_family = AF_UNIX;
    rtString_Copy(un->sun_path, addr + 7, sizeof(un->sun_path));
    //chmod(un->sun_path, S_IRUSR|S_IWUSR|S_IRGRP|S_IWGRP|S_IROTH|S_IWOTH);

    return RT_OK;
  }

  if (strncmp(addr, "tcp://", 6) != 0)
    return RT_ERROR_INVALID_ARG;

  err = rtSocketStorage_ParsePort(addr, &port);
  if (err != RT_OK)
    return err;

  char const* p = strrchr(addr + 6, ':');
  if (!p)
  {
    rtLog_Warn("invalid address string:%s", (addr+6));
    return RT_ERROR_INVALID_ARG;
  }

  ipLength = (size_t)(p - (addr + 6));
  if (ipLength >= sizeof(ip))
  {
    rtLog_Warn("invalid address string: host is too long");
    return RT_ERROR_INVALID_ARG;
  }

  memcpy(ip, addr + 6, ipLength);
  ip[ipLength] = '\0';
  rtLog_Debug("parsing ip address:%s", ip);
  if (!rtSocket_IsNumeric(ip))
  {
    char temp[64];
    memset(temp, 0, sizeof(temp));

    rtLog_Debug("'%s' is not numeric, resolving to v4 address", ip);
    err = rtSocket_InterfaceNameToAddress(ip, temp, sizeof(temp));
    if (err != RT_OK)
    {
      rtLog_Error("failed to find v4 address assigned to '%s'", ip);
      return err;
    }

    rtLog_Debug("'%s' has v4 address '%s'", ip, temp);
    memset(ip, 0, sizeof(ip));
    rtString_Copy(ip, temp, sizeof(ip));
  }

  v4 = (struct sockaddr_in *) ss;
  ret = inet_pton(AF_INET, ip, &v4->sin_addr);

  if (ret == 1)
  {
    #ifndef __linux__
    v4->sin_len = sizeof(struct sockaddr_in);
    #endif

    v4->sin_family = AF_INET;
    v4->sin_port = htons(port);
    ss->ss_family = AF_INET;

    return RT_OK;
  }
  else if (ret == 0)
  {
    v6 = (struct sockaddr_in6 *) ss;
    ret = inet_pton(AF_INET6, ip, &v6->sin6_addr);
    if (ret == 1)
    {
      // it's a numeric address
      v6->sin6_family = AF_INET6;
      v6->sin6_port = htons(port);
    }
  }
  else
  {
    return rtErrorFromErrno(errno);
  }
  return RT_OK;
}
