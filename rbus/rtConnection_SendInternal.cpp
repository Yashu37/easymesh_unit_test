/*
 * HANDLER: rtConnection_SendInternal (ORIGINAL)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rtmessage/rtConnection.c:1204 (the library copy is static-free but its callers are not
 * linked here; made extern "C"), together with rtConnection_ShouldReregister (rtConnection.c:196), also verbatim.
 * Local array: struct iovec send_vec[2] = {{con->send_buffer, header.header_length}, {message, header.payload_length}}.
 * Scaffolding: struct _rtConnection is the real layout PREFIX (common.h: fd, local / remote endpoint, send_buffer, send_buffer_in_use - the only members this function reads). The
 * harness links the desktop build of librtMessage, which has MSG_ROUNDTRIP_TIME ON (T1..T5 in the header, 72 byte header base), so this file is compiled with MSG_ROUNDTRIP_TIME too
 * and the #ifdef MSG_ROUNDTRIP_TIME block of the function is active; WITH_SPAKE2 and ENABLE_ROUTER_BENCHMARKING are OFF. rtLog_* are variadic no-op functions. rtMessageHeader_Init / _Encode, rtString_Copy,
 * rtErrorFromErrno and sendmsg are the real ones; the connection is one end of an AF_UNIX socketpair.
 */
#define MSG_ROUNDTRIP_TIME 1   /* the library the harness links (desktop build) is built with it: header base 72 bytes, T1..T5 fields */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/uio.h>
#include "common.h"
#include <rtError.h>
#include <rtMessageHeader.h>
#include <rtString.h>

#undef rtLog_Error
#undef rtLog_Debug
static void harness_log(const char* format, ...) { (void)format; }
#define rtLog_Error(...) harness_log(__VA_ARGS__)
#define rtLog_Debug(...) harness_log(__VA_ARGS__)

static int
rtConnection_ShouldReregister(rtError e)
{
  if (rtErrorFromErrno(ENOTCONN) == e) return 1;
  if (rtErrorFromErrno(EPIPE) == e) return 1;
  return 0;
}

extern "C" rtError
rtConnection_SendInternal(rtConnection con, uint8_t const* buff, uint32_t n, char const* topic,
  char const* reply_topic, int flags, uint32_t sequence_number, uint64_t T1, uint64_t T2, uint64_t T3)
{
  rtError err;
  int num_attempts;
  int max_attempts;
  ssize_t bytes_sent;
  rtMessageHeader header;
  uint8_t const* message =NULL;
  uint32_t message_length;

  if (!con)
    return rtErrorFromErrno(EINVAL);

#ifdef MSG_ROUNDTRIP_TIME
  rtTime_t send_time;
  rtTime_Now(&send_time);
#endif

#ifdef WITH_SPAKE2
  /*encrypte all non-internal messages*/
  if (rtConnection_IsSecure(con) && topic[0] != '_')
  {
    rtLog_Debug("encrypting message");

    if ((err = rtCipher_Encrypt(con->cipher, buff, n, con->encryption_buffer, RTMSG_SEND_BUFFER_SIZE, &message_length)) != RT_OK)
    {
      rtLog_Error("failed to encrypt payload, not sending message. %s", rtStrError(err));
      return err;
    }

    message = (uint8_t *)con->encryption_buffer;
    flags |= rtMessageFlags_Encrypted;
  }
  else
#endif
  {
    message = (uint8_t *) buff;
    message_length = n;
  }

  max_attempts = 3;
  num_attempts = 0;

  rtMessageHeader_Init(&header);
  header.payload_length = message_length;

  if(topic)
  {
    header.topic_length = rtString_Copy(header.topic, topic, RTMSG_HEADER_MAX_TOPIC_LENGTH);
  }
  if (reply_topic)
  {
    header.reply_topic_length = rtString_Copy(header.reply_topic, reply_topic, RTMSG_HEADER_MAX_TOPIC_LENGTH);
  }
  else
  {
    header.reply_topic[0] = '\0';
    header.reply_topic_length = 0;
  }
  header.sequence_number = sequence_number;
  header.flags = flags;
#ifdef MSG_ROUNDTRIP_TIME
  if(header.flags & rtMessageFlags_Request)
  {
       header.T1 = (uint64_t)send_time.tv_sec * 1000000000LL + send_time.tv_nsec;
  }
  if(header.flags & rtMessageFlags_Response)
  {
       header.T1 = T1;
       header.T2 = T2;
       header.T3 = T3;
       header.T4 = (uint64_t)send_time.tv_sec * 1000000000LL + send_time.tv_nsec;
  }
#else
  (void)T1;
  (void)T2;
  (void)T3;
#endif
#ifdef ENABLE_ROUTER_BENCHMARKING
  if(1 == g_taint_packets)
    header.flags |= rtMessageFlags_Tainted;
#endif
  if(con->send_buffer_in_use)
    rtLog_Error("send_buffer in use!");

  con->send_buffer_in_use=1;
  err = rtMessageHeader_Encode(&header, con->send_buffer);
  if (err != RT_OK)
  {
    con->send_buffer_in_use=0;
    return err;
  }

  struct iovec send_vec[] = {{con->send_buffer, header.header_length}, {(void *)message, header.payload_length}};
  struct msghdr send_hdr = {NULL, 0, send_vec, 2, NULL, 0, 0};

  do
  {
    err = RT_OK;
    bytes_sent = sendmsg(con->fd, &send_hdr, MSG_NOSIGNAL);
    if (bytes_sent != (ssize_t)(header.header_length + header.payload_length))
    {
      if (bytes_sent == -1)
        err = rtErrorFromErrno(errno);
      else
        err = RT_FAIL;
    }

    if (err != RT_OK && rtConnection_ShouldReregister(err))
    {
      con->send_buffer_in_use=0;
      return RT_NO_CONNECTION;
    }
  }
  while ((err != RT_OK) && (num_attempts++ < max_attempts));
  con->send_buffer_in_use=0;

  return err;
}
