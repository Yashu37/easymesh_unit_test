/*
 * HANDLER: rtRouted_RegisterNewClient (FIXED copy: NULL remote endpoint, see fix 1)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-22) src/rtmessage/rtrouted.c: rtRouted_RegisterNewClient and the static rtConnectedClient_Init it calls
 * (static there, made extern "C" / renamed rn_...; the WITH_SPAKE2 block is kept verbatim but compiled out exactly as in this build). Arrays: remote_address[108] (written by the real
 * rtSocketStorage_ToString), new_client->ident[RTMSG_ADDR_MAX] (snprintf), read_buffer / send_buffer (rt_malloc(8192) + memset).
 * Scaffolding: gClients -> rn_gClients (the runner creates the vector).
 */
#define MSG_ROUNDTRIP_TIME 1
#define gClients rn_gClients
#define rtConnectedClient_Init rn_rtConnectedClient_Init
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include "common.h"
#include <rtError.h>
#include <rtLog.h>
#include <rtMemory.h>
#include <rtVector.h>
#include <rtSocket.h>
#include <rtMessageHeader.h>
#include <rtrouteBase.h>

rtVector rn_gClients = NULL;

static void
rtConnectedClient_Init(rtConnectedClient* clnt, int fd, struct sockaddr_storage* remote_endpoint)
{
  clnt->fd = fd;
  clnt->state = rtConnectionState_ReadHeaderPreamble;
  clnt->bytes_read = 0;
  clnt->bytes_to_read = RTMESSAGEHEADER_PREAMBLE_LENGTH;
  clnt->read_buffer = (uint8_t *) rt_malloc(RTMSG_CLIENT_READ_BUFFER_SIZE);
  clnt->send_buffer = (uint8_t *) rt_malloc(RTMSG_CLIENT_READ_BUFFER_SIZE);
  memcpy(&clnt->endpoint, remote_endpoint, sizeof(struct sockaddr_storage));
  memset(clnt->read_buffer, 0, RTMSG_CLIENT_READ_BUFFER_SIZE);
  memset(clnt->send_buffer, 0, RTMSG_CLIENT_READ_BUFFER_SIZE);
  clnt->read_buffer_capacity = RTMSG_CLIENT_READ_BUFFER_SIZE;
#ifdef WITH_SPAKE2
  clnt->cipher = NULL;
  clnt->encryption_key = NULL;
  clnt->encryption_buffer = NULL;
#endif
  rtMessageHeader_Init(&clnt->header);
}

extern "C" void
rn_rtRouted_RegisterNewClient(int fd, struct sockaddr_storage* remote_endpoint)
{
  char remote_address[108];
  uint16_t remote_port;
  rtConnectedClient* new_client;

  /* start fix 1 */
  if (!remote_endpoint)
    return;   /* rtConnectedClient_Init copies *remote_endpoint with memcpy: a NULL endpoint crashed; register nothing */
  /* end fix 1 */

  remote_address[0] = '\0';
  remote_port = 0;
  new_client = (rtConnectedClient *)rt_malloc(sizeof(rtConnectedClient));
  new_client->fd = -1;
  new_client->inbox[0] = '\0';

  rtConnectedClient_Init(new_client, fd, remote_endpoint);
  rtSocketStorage_ToString(&new_client->endpoint, remote_address, sizeof(remote_address), &remote_port);
  snprintf(new_client->ident, RTMSG_ADDR_MAX, "%s:%d/%d", remote_address, remote_port, fd);
  rtVector_PushBack(gClients, new_client);

  rtLog_Debug("new client:%s", new_client->ident);
}
