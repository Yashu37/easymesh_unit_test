/*
 * HANDLER: rtConnection_ConnectAndRegister (FIXED copy: unusable endpoint family fix 1, in-use listener without expression fix 2)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-22) src/rtmessage/rtConnection.c: rtConnection_ConnectAndRegister (static there, made extern "C" and
 * renamed cr_rtConnection_ConnectAndRegister; the WITH_SPAKE2 block is kept verbatim but compiled out exactly as in this build). Local arrays: remote_addr[128], local_addr[128], tbuff1/2/3[100].
 * The real rtSocketStorage_*, rtSocket_GetLocalEndpoint, rtTime_*, rtLog_*, rtMessage_* (library) are used; struct _rtConnection is the copy in cr_conn.h (named struct _cr_conn; the only other change is the type name of the con parameter).
 * Scaffolding: rtConnection_SendMessage -> cr_SendMessage, a stand-in that records the message the function sends for each restored listener (topic, "add", "topic", "route_id"); it belongs to another row.
 */
#define rtConnection_SendMessage cr_SendMessage
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <pthread.h>
#include "common.h"
#include "cr_conn.h"
#include <rtError.h>
#include <rtLog.h>
#include <rtSocket.h>
#include <rtTime.h>
#include <rtMessage.h>

#ifndef SOL_TCP
#define SOL_TCP 6
#endif

int cr_sent_count = 0;
char cr_sent_expr[256][64];
int cr_sent_id[256];
int cr_sent_add[256];
char cr_sent_topic[256][64];
static rtError cr_SendMessage(struct _cr_conn* con, rtMessage msg, char const* topic)
{
  (void)con;
  if (cr_sent_count < 256) {
    int add = -1, id = -1; char* e = NULL;
    rtMessage_GetInt32(msg, "add", &add);
    rtMessage_GetInt32(msg, "route_id", &id);
    rtMessage_GetString(msg, "topic", &e);
    snprintf(cr_sent_expr[cr_sent_count], 64, "%s", e ? e : "(null)");
    snprintf(cr_sent_topic[cr_sent_count], 64, "%s", topic ? topic : "(null)");
    cr_sent_add[cr_sent_count] = add; cr_sent_id[cr_sent_count] = id; cr_sent_count++;
  }
  return RT_OK;
}

extern "C" rtError
cr_rtConnection_ConnectAndRegister(struct _cr_conn* con, rtTime_t* reconnect_time)
{
  int i = 1;
  int ret = 0;
  int fdManip = 0;
  uint16_t remote_port = 0;
  uint16_t local_port = 0;
  char remote_addr[128] = {0};
  char local_addr[128] = {0};
  socklen_t socket_length;
  int first_to_handle = false;
  int is_first_connect = true;
  int reconnect_in_progress = 0;
  rtTime_t last_reconnect_time;
  char tbuff1[100];
  char tbuff2[100];
  char tbuff3[100];

  if (!con)
    return rtErrorFromErrno(EINVAL);

  if(con->fd != -1)
    is_first_connect = false;

  if(is_first_connect)
  {
    rtLog_Debug("ConnectAndRegister creating first connection");
    rtTime_Now(&con->reconnect_time);
  }
  else
  {
    // Get the last connected time.!
    last_reconnect_time = con->reconnect_time;

    pthread_mutex_lock(&con->reconnect_mutex);

    reconnect_in_progress = con->reconnect_in_progress;

    if(!con->reconnect_in_progress)
    {
      if(rtTime_Compare(reconnect_time, &con->reconnect_time) > 0)
      {
        first_to_handle = true;
        con->reconnect_in_progress = true;
        rtTime_Now(&con->reconnect_time);
      }
    }
    pthread_mutex_unlock(&con->reconnect_mutex);

    rtLog_Debug("ConnectAndRegister reconnect state first_to_handle=%d reconnect_in_progress=%d threads_time=[%s] last_reconnect_time=[%s] new_reconnect_time=[%s]",
      first_to_handle, reconnect_in_progress,
      rtTime_ToString(&con->start_time, tbuff1),
      rtTime_ToString(&last_reconnect_time, tbuff2),
      rtTime_ToString(&con->reconnect_time, tbuff3));

    if(!first_to_handle)
    {
      if(con->reconnect_in_progress)
      {
        rtLog_Debug("ConnectAndRegister waiting for reconnect start");
        while(con->reconnect_in_progress)
          usleep(100000);
        rtLog_Debug("ConnectAndRegister waiting for reconnect end");
      }
      else
      {
        rtLog_Debug("ConnectAndRegister reconnect previously complete");
      }
      return RT_OK;
    }
  }

  /* start fix 1 */
  if (con->remote_endpoint.ss_family != AF_INET && con->remote_endpoint.ss_family != AF_INET6 && con->remote_endpoint.ss_family != AF_UNIX)
  {
    /* rtSocketStorage_GetLength abort()s for any other family (e.g. an endpoint that was never filled in) */
    if (!is_first_connect)
      con->reconnect_in_progress = 0;
    return rtErrorFromErrno(EAFNOSUPPORT);
  }
  /* end fix 1 */

  rtSocketStorage_GetLength(&con->remote_endpoint, &socket_length);

  if (con->fd != -1)
    close(con->fd);

  rtLog_Debug("connecting to router");
  con->fd = socket(con->remote_endpoint.ss_family, SOCK_STREAM, 0);
  if (con->fd == -1)
    return rtErrorFromErrno(errno);
  rtLog_Debug("router connection up");

  fdManip = fcntl(con->fd, F_GETFD);
  if (fdManip < 0)
    return rtErrorFromErrno(errno);

  fdManip = fcntl(con->fd, F_SETFD, fdManip | FD_CLOEXEC);
  if (fdManip < 0)
    return rtErrorFromErrno(errno);

  if (setsockopt(con->fd, SOL_TCP, TCP_NODELAY, &i, sizeof(i)) < 0)
  {
    rtLog_Debug("setsockopt(TCP_NODELAY) failed: %s", strerror(errno));
  }
  rtSocketStorage_ToString(&con->remote_endpoint, remote_addr, sizeof(remote_addr), &remote_port);

  int retry = 0;

  while (retry < con->max_retries || con->max_retries < 0 /*unlimited retries*/)
  {
    rtLog_Debug("trying connect");
    ret = connect(con->fd, (struct sockaddr *)&con->remote_endpoint, socket_length);
    if (ret == -1)
    {
      int err = errno;
      if (err == ECONNREFUSED || (err == ENOENT && con->remote_endpoint.ss_family == AF_UNIX))
      {
        rtLog_Debug("no connection yet. will retry");
      }
      else
      {
        rtLog_Warn("unexpected error %s:%d. err:%d=%s. will retry", remote_addr, remote_port, err, strerror(err));
      }
#if 0
      rtConnection_EnsureRoutingDaemon();
#endif
      sleep(1);
      retry++;
    }
    else
    {
      rtLog_Debug("connection made");
      break;
    }
  }

  if(-1 == ret) {
    rtLog_Warn("failed to connected after %d attempts", retry);
    con->reconnect_in_progress = 0;
    return RT_NO_CONNECTION;
  }

  rtSocket_GetLocalEndpoint(con->fd, &con->local_endpoint);

  rtSocketStorage_ToString(&con->local_endpoint, local_addr, sizeof(local_addr), &local_port);
  rtLog_Debug("connect %s:%d -> %s:%d", local_addr, local_port, remote_addr, remote_port);

  /*first connect return here*/
  if(is_first_connect)
  {
    con->reconnect_in_progress = 0;
    return RT_OK;
  }

  /*on reconnect, add back all listeners */
  for (i = 0; i < RTMSG_LISTENERS_MAX; ++i)
  {
    char* expression = NULL;
    uint32_t subscription_id = 0;

    /* Copy under the lock; sending takes con->mutex itself. */
    pthread_mutex_lock(&con->mutex);
    /* start fix 2 */
    if (con->listeners[i].in_use && con->listeners[i].expression)   /* strdup(NULL) crashed for an in-use listener without expression */
    /* end fix 2 */
    {
      expression = strdup(con->listeners[i].expression);
      if (!expression)
      {
        pthread_mutex_unlock(&con->mutex);
        rtLog_Error("failed to restore listener subscription on reconnect");
        /* Force waiting/active callers to see a disconnect while keeping con->fd != -1 so the next attempt replays listeners. */
        shutdown(con->fd, SHUT_RDWR);
        con->reconnect_in_progress = 0;
        return rtErrorFromErrno(ENOMEM);
      }
      subscription_id = con->listeners[i].subscription_id;
    }
    pthread_mutex_unlock(&con->mutex);

    if (expression)
    {
      rtMessage m;
      rtMessage_Create(&m);
      rtMessage_SetInt32(m, "add", 1);
      rtMessage_SetString(m, "topic", expression);
      rtMessage_SetInt32(m, "route_id", subscription_id);
      rtConnection_SendMessage(con, m, "_RTROUTED.INBOX.SUBSCRIBE");
      rtMessage_Release(m);
      free(expression);

      /*TODO: we need to readd all the aliases too -- would this allow rbus to recover from broker crash ?*/
    }
  }

#ifdef WITH_SPAKE2
  /*on reconnect, rerun key exchange since broker would have lost our key if it restarted */
  if(con->cipher)
  {
     rtLog_Debug("Recreating cipher");
     rtCipher_Destroy(con->cipher);
      ret = rtCipher_CreateCipherSpake2Plus(&con->cipher, con->spakeconfig);
      if(ret != RT_OK)
      {
        rtLog_Error("failed to initialize spake2 based cipher");
        //rtConnection_Destroy(con);
        con->reconnect_in_progress = 0;
        return ret;
      }

    ret = rtCipher_RunKeyExchangeClient(con->cipher, con);
    if (ret != RT_OK)
    {
      rtLog_Error("failed to do key exchange");
      //rtConnection_Destroy(con);
      con->reconnect_in_progress = 0;
      return ret;
    }
  }
#endif
  con->reconnect_in_progress = 0;
  return RT_OK;
}
