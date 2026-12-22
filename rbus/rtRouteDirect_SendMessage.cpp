/*
 * HANDLER: rtRouteDirect_SendMessage (FIXED copy: unterminated clientTopic, see fix 1)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-22) src/rtmessage/rtrouteBase.c: rtRouteDirect_SendMessage (renamed rs_rtRouteDirect_SendMessage so it
 * does not interpose the library's copy). Arrays: static uint8_t buffer[RTMSG_CLIENT_READ_BUFFER_SIZE] (8192, the encoded header is written into it) and struct iovec send_vec[2]
 * = {{buffer, header_length}, {pInBuff, inLength}}. The harness is compiled with MSG_ROUNDTRIP_TIME like the library it links (72 byte header base).
 * Scaffolding: none - rtMessageHeader_Init / _Encode, rtString_Copy, rtLog_* and sendmsg are the real ones; the client descriptor is one end of an AF_UNIX socketpair.
 */
#define MSG_ROUNDTRIP_TIME 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/uio.h>
#include <sys/socket.h>
#include "common.h"
#include <rtError.h>
#include <rtLog.h>
#include <rtString.h>
#include <rtMessageHeader.h>

extern "C" rtError
rs_rtRouteDirect_SendMessage(const rtPrivateClientInfo* pClient, uint8_t const* pInBuff, int inLength, uint32_t subscriptionId, bool rawData)
{
    rtError ret = RT_OK;
    rtMessageHeader new_header;
    ssize_t bytes_sent;

    if (pClient && pInBuff && (inLength > 0)
        /* start fix 1 */
        && (memchr(pClient->clientTopic, '\0', sizeof(pClient->clientTopic)) != NULL)   /* rtString_Copy / strlen read clientTopic until a NUL: an unterminated array was read past its end */
        /* end fix 1 */
       )
    {
        rtMessageHeader_Init(&new_header);
        new_header.sequence_number = 1;
        new_header.flags = rtMessageFlags_RawBinary;

        if(rawData)
            new_header.control_data = subscriptionId; /* Rawdata unique subscription ID */
        else
            new_header.control_data = pClient->clientID;

        rtString_Copy(new_header.topic, pClient->clientTopic, RTMSG_HEADER_MAX_TOPIC_LENGTH);
        new_header.topic_length = strlen(pClient->clientTopic);
        new_header.reply_topic[0] = '\0';
        new_header.reply_topic_length = 0;

        new_header.payload_length = inLength;


        rtLog_Debug("SendMessage topic=%s expression...", new_header.topic);
        static uint8_t buffer[RTMSG_CLIENT_READ_BUFFER_SIZE];

        memset(buffer, 0, RTMSG_CLIENT_READ_BUFFER_SIZE);
        rtMessageHeader_Encode(&new_header, buffer);
        struct iovec send_vec[] = {{buffer, new_header.header_length}, {(void *)pInBuff, inLength}};
        struct msghdr send_hdr = {NULL, 0, send_vec, 2, NULL, 0, 0};
        do
        {
          bytes_sent = sendmsg(pClient->clientFD, &send_hdr, MSG_NOSIGNAL);
          if (bytes_sent == -1)
          {
            if (errno == EBADF)
              ret = rtErrorFromErrno(errno);
            else
            {
              rtLog_Warn("error forwarding message to client. %d %s", errno, strerror(errno));
              ret = RT_FAIL;
            }
            break;
          }
        } while(0);
    }
    else
        ret = RT_ERROR;

    return ret;
}
