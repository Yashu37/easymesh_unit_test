/*
 * HANDLER: logTreeTopic (FIXED copy: NULL topic / NULL list entries, see fixes 1 and 2)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-23) src/rtmessage/rtRoutingTree.c: appendLogMessage and logTreeTopic (both static there; here logTreeTopic is
 * extern "C" and renamed lt_logTreeTopic, appendLogMessage renamed lt_appendLogMessage). Local array: char logLine[1024] in every recursion level; appendLogMessage() adds with
 * vsnprintf(buffer + strlen(buffer), len - strlen(buffer) - 1, ...), so a line is cut at 1022 characters.
 * Scaffolding: rtLogPrintf (which rtLog_Info expands to) -> lt_rtLogPrintf, a stand-in that records the formatted message in lt_lines; the tree types, rtList_* and rtListItem_* are the real ones
 * (rtRoutingTree.h / librtMessage).
 */
#define rtLogPrintf lt_rtLogPrintf
#define logTreeTopic lt_logTreeTopic
#define appendLogMessage lt_appendLogMessage
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "common.h"
#include <rtLog.h>
#include <rtList.h>
#include <rtRoutingTree.h>

std::vector<std::string> lt_lines;
extern "C" void lt_rtLogPrintf(rtLogLevel level, const char* pModule, const char* file, int line, const char* format, ...)
{
  (void)level; (void)pModule; (void)file; (void)line;
  char msg[8192]; va_list ap; va_start(ap, format); vsnprintf(msg, sizeof(msg), format, ap); va_end(ap);
  lt_lines.push_back(msg);
}

static void appendLogMessage(char* buffer, size_t len, const char* format, ...)
{
    size_t len2 = strlen(buffer);
    va_list vl;
    va_start(vl,format);
    vsnprintf(buffer + len2, len -len2 -1, format, vl);
    va_end(vl);
}

extern "C" void logTreeTopic(rtTreeTopic* topic, int depth)
{
    rtListItem childItem;
    rtListItem routeItem;
    rtTreeTopic* child;
    rtTreeRoute* route;
    size_t sz1 = 0, sz2 = 0;
    char logLine[1024] = {0};

    /* start fix 1 */
    if(!topic)
        return;     /* a NULL topic (also a NULL entry of childList) is skipped instead of dereferenced */
    /* end fix 1 */

    if(topic->routeList)
        rtList_GetSize(topic->routeList, &sz1);
    if(topic->routeList2)
        rtList_GetSize(topic->routeList2, &sz2);
    appendLogMessage(logLine, 1024, "%s %d,%d [", topic->parent == NULL ? "root" : topic->fullName, (int)sz1, (int)sz2);

    if(topic->routeList)
    {
        rtList_GetFront(topic->routeList, &routeItem);
        while(routeItem)
        {
            rtListItem_GetData(routeItem, (void**)&route);
            /* start fix 2 */
            appendLogMessage(logLine, 1024, "%p", route ? route->route : NULL);
            /* end fix 2 */
            rtListItem_GetNext(routeItem, &routeItem);
            if(routeItem)
                appendLogMessage(logLine, 1024, ",");
        }
    }
    appendLogMessage(logLine, 1024, "] (");
    if(topic->routeList2)
    {
        rtList_GetFront(topic->routeList2, &routeItem);
        while(routeItem)
        {
            rtListItem_GetData(routeItem, (void**)&route);
            rtListItem_GetNext(routeItem, &routeItem);
            /* start fix 2 */
            appendLogMessage(logLine, 1024, "%p", route ? route->route : NULL);
            /* end fix 2 */
            if(routeItem)
                appendLogMessage(logLine, 1024, ",");
        }
    }
    appendLogMessage(logLine, 1024, ")");

    rtLog_Info("%s", logLine);

    if(topic->childList)
    {
        rtList_GetFront(topic->childList, &childItem);
        while(childItem)
        {
            rtListItem_GetData(childItem, (void**)&child);
            logTreeTopic(child, depth+1);
            rtListItem_GetNext(childItem, &childItem);
        }
    }
}
