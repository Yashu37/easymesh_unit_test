/*
 * HANDLER: rtRouted_SendMessage (FIXED copy: NULL request_hdr, unterminated topic, destination without send_buffer, see fixes 1-3)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-23) src/rtmessage/rtrouted.c: rtRouted_SendMessage (static there, made extern "C" and renamed sm_rtRouted_SendMessage).
 * Local array: struct iovec send_vec[2] = {{client->send_buffer, request_hdr->header_length}, {buffer, size}} handed to sendmsg() (header_length is set by the real rtMessageHeader_Encode just before).
 * Scaffolding (belongs to other rows): gRoutingTree -> sm_gRoutingTree (the real routing tree code, sm_rtRoutingTree.cpp, is a verbatim copy of develop rtRoutingTree.c); rtRouted_PrintClientInfo ->
 * sm_rtRouted_PrintClientInfo (counts its calls). rtMessage_ToByteArray / rtMessage_FreeByteArray / rtMessageHeader_Encode / rtErrorFromErrno / sendmsg are the real ones.
 */
#define MSG_ROUNDTRIP_TIME 1
#define rtRouted_SendMessage sm_rtRouted_SendMessage
#define gRoutingTree sm_gRoutingTree
#define rtRouted_PrintClientInfo sm_rtRouted_PrintClientInfo
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include "common.h"
#include <rtError.h>
#include <rtLog.h>
#include <rtList.h>
#include <rtMessage.h>
#include <rtMessageHeader.h>
#include <rtrouteBase.h>
#include <rtRoutingTree.h>

rtRoutingTree sm_gRoutingTree = NULL;
int sm_print_calls = 0;
static void rtRouted_PrintClientInfo(rtConnectedClient* clnt) { (void)clnt; sm_print_calls++; }

extern "C" rtError
rtRouted_SendMessage(rtMessageHeader * request_hdr, rtMessage message, rtConnectedClient* skipClient)
{
  rtError ret = RT_OK;
  ssize_t bytes_sent;
  uint8_t* buffer = NULL;
  uint32_t size;
  rtConnectedClient * client = NULL;
  rtList list;
  rtListItem item;
  int found_dest = 0;

  /* start fix 1 */
  if(!request_hdr)
    return RT_ERROR_INVALID_ARG;
  /* end fix 1 */
  /* start fix 2 */
  if(memchr(request_hdr->topic, '\0', sizeof(request_hdr->topic)) == NULL)
    return RT_ERROR_INVALID_ARG;   /* the topic is tokenised and logged with %s: it must end inside its array */
  /* end fix 2 */

  rtMessage_ToByteArray(message, &buffer, &size);
  request_hdr->payload_length = size;

  /*Find the route to populate control_id field.*/
  rtRouteEntry *route = NULL;
  rtRoutingTree_GetTopicRoutes(gRoutingTree, request_hdr->topic, &list);
  if(list)
  {
    rtList_GetFront(list, &item);
    while(item)
    {
      rtTreeRoute* treeRoute;
      rtListItem_GetData(item, (void**)&treeRoute);
      rtListItem_GetNext(item, &item);
      route = treeRoute->route;
      /* start fix 3 */
      if(route && route->subscription && route->subscription->client && route->subscription->client->send_buffer)
      /* end fix 3 */
      {
        rtLog_Debug("SendMessage topic=%s expression=%s", request_hdr->topic, route->expression);
        found_dest = 1;
        request_hdr->control_data = route->subscription->id;
        client = route->subscription->client;
        if(client != skipClient)
        {
          rtMessageHeader_Encode(request_hdr, client->send_buffer);
          struct iovec send_vec[] = {{client->send_buffer, request_hdr->header_length}, {(void *)buffer, size}};
          struct msghdr send_hdr = {NULL, 0, send_vec, 2, NULL, 0, 0};
          do
          {
            bytes_sent = sendmsg(client->fd, &send_hdr, MSG_NOSIGNAL);
            if (bytes_sent == -1)
            {
              if (errno == EBADF)
                ret = rtErrorFromErrno(errno);
              else
              {
                rtLog_Warn("error forwarding message to client. %d %s", errno, strerror(errno));
                rtRouted_PrintClientInfo(client);
                if(skipClient)
                  rtRouted_PrintClientInfo(skipClient);
                ret = RT_FAIL;
              }
              break;
            }

          } while(0);
        }
      }
    }
  }
  if(!found_dest)
  {
    if(strcmp(request_hdr->topic, "_RTROUTED.ADVISORY"))
    {
      ret = RT_FAIL;
      rtLog_Warn("Could not find route to destination. Topic=%s ", request_hdr->topic);
    }
  }
  rtMessage_FreeByteArray(buffer);
  return ret;
}
