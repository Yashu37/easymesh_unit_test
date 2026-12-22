/*
 * HANDLER: rtRouted_ForwardMessage (FIXED copy: NULL arguments fix 1, unterminated topic arrays fix 2)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-22) src/rtmessage/rtrouted.c: rtRouted_ForwardMessage (static there, made extern "C" and renamed
 * fm_rtRouted_ForwardMessage; the WITH_SPAKE2 block is kept verbatim but is compiled out exactly as in this build). It uses the real rtMessageHeader_Init / _Encode, rtString_Copy, rtLog_*, sendmsg and
 * the real rtConnectedClient / rtSubscription from rtrouteBase.h.
 * Scaffolding: g_enable_traffic_monitor -> fm_g_enable_traffic_monitor; rtRouted_TrafficMonitorLog and rtRouted_PrintClientInfo are stand-ins that only count their calls (they belong to other rows of the list).
 */
#define MSG_ROUNDTRIP_TIME 1
#define g_enable_traffic_monitor fm_g_enable_traffic_monitor
#define rtRouted_TrafficMonitorLog fm_rtRouted_TrafficMonitorLog
#define rtRouted_PrintClientInfo fm_rtRouted_PrintClientInfo
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include "common.h"
#include <rtError.h>
#include <rtLog.h>
#include <rtMessageHeader.h>
#include <rtrouteBase.h>

int fm_g_enable_traffic_monitor = 0;
int fm_monitor_calls = 0;
int fm_printinfo_calls = 0;
static rtError rtRouted_TrafficMonitorLog(rtConnectedClient* sender, rtMessageHeader* hdr, uint8_t const* buff, int n, rtSubscription* subscription)
{ (void)sender; (void)hdr; (void)buff; (void)n; (void)subscription; fm_monitor_calls++; return RT_OK; }
static void rtRouted_PrintClientInfo(rtConnectedClient* clnt) { (void)clnt; fm_printinfo_calls++; }

extern "C" rtError
fm_rtRouted_ForwardMessage(rtConnectedClient* sender, rtMessageHeader* hdr, uint8_t const* buff, int n, rtSubscription* subscription)
{
  ssize_t bytes_sent;

  /* start fix 1 */
  if (!hdr || !subscription || !subscription->client || !subscription->client->send_buffer)
    return RT_ERROR;   /* hdr, subscription, its client and the client send buffer are dereferenced below */
  /* end fix 1 */

  (void) sender;

  if(1 == g_enable_traffic_monitor)
    rtRouted_TrafficMonitorLog(sender, hdr, buff, n, subscription);

  rtMessageHeader new_header;
  rtMessageHeader_Init(&new_header);
  new_header.version = hdr->version;
  new_header.header_length = hdr->header_length;
  new_header.sequence_number = hdr->sequence_number;
  new_header.control_data = subscription->id;
  new_header.payload_length = hdr->payload_length;
  new_header.topic_length = hdr->topic_length;
  new_header.reply_topic_length = hdr->reply_topic_length;
  new_header.flags = hdr->flags;
  /* start fix 2 */
  /* rtString_Copy (snprintf "%s") reads the source until a NUL: an unterminated topic / reply_topic array was read past its end */
  strncpy(new_header.topic, hdr->topic, RTMSG_HEADER_MAX_TOPIC_LENGTH - 1);
  new_header.topic[RTMSG_HEADER_MAX_TOPIC_LENGTH - 1] = '\0';
  strncpy(new_header.reply_topic, hdr->reply_topic, RTMSG_HEADER_MAX_TOPIC_LENGTH - 1);
  new_header.reply_topic[RTMSG_HEADER_MAX_TOPIC_LENGTH - 1] = '\0';
  /* end fix 2 */

#ifdef MSG_ROUNDTRIP_TIME
  new_header.T1 = hdr->T1;
  new_header.T2 = hdr->T2;
  new_header.T3 = hdr->T3;
  new_header.T4 = hdr->T4;
  new_header.T5 = hdr->T5;
#endif

#ifdef WITH_SPAKE2
  if(hdr->flags & rtMessageFlags_Encrypted)
  {
    uint32_t decryptedLength;

    rtLog_Debug("received encrypted message: key=%p topic=%s", sender->encryption_key, hdr->topic);

    if(!sender->encryption_key)
    {
      rtLog_Info("no encryption key found, cannot decrypt message");
      return RT_FAIL;
    }

    if(rtCipher_DecryptWithKey( sender->encryption_key,
                                buff,
                                n,
                                sender->encryption_buffer,
                                RTMSG_CLIENT_READ_BUFFER_SIZE,
                                &decryptedLength ) != RT_OK)
    {
      rtLog_Error("failed to decrypt message");
      return RT_FAIL;
    }

    buff = sender->encryption_buffer;
    n = decryptedLength;
    new_header.payload_length = decryptedLength;
    new_header.flags &= ~rtMessageFlags_Encrypted;
  }

  /*since each client has a unique key we must re-encrypt using its key*/
  if(subscription->client->encryption_key)
  {
    uint32_t encryptedLength;

    rtLog_Debug("sending encrypted message");

    if(rtCipher_EncryptWithKey( subscription->client->encryption_key,
                                buff,
                                n,
                                subscription->client->encryption_buffer,
                                RTMSG_CLIENT_READ_BUFFER_SIZE,
                                &encryptedLength ) != RT_OK)
    {
      rtLog_Error("failed to encrypt message");
      return RT_FAIL;
    }
    buff = subscription->client->encryption_buffer;
    n = encryptedLength;
    new_header.payload_length = encryptedLength;
    new_header.flags |= rtMessageFlags_Encrypted;
  }
#endif

  rtMessageHeader_Encode(&new_header, subscription->client->send_buffer);

  //rtDebug_PrintBuffer("fwd header", (uint8_t*) buff, n);
  struct iovec send_vec[] = {{subscription->client->send_buffer, new_header.header_length}, {(void *)buff, (size_t)n}};
  struct msghdr send_hdr = {NULL, 0, send_vec, 2, NULL, 0, 0};

  bytes_sent = sendmsg(subscription->client->fd, &send_hdr, MSG_NOSIGNAL);
  if (bytes_sent == -1)
  {
    if (errno == EBADF)
    {
      return rtErrorFromErrno(errno);
    }
    else
    {
      rtLog_Warn("error forwarding message to client. %d %s", errno, strerror(errno));
      rtRouted_PrintClientInfo(subscription->client);
    }
    return RT_FAIL;
  }
  return RT_OK;
}
