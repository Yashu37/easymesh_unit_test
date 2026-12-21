/*
 * HANDLER: rbusEvent_PublishRawData (ORIGINAL, crash reproducer: no fix applied)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rbus/rbus.c (made extern "C"). The per-subscriber publish loop of older trees is gone upstream. Local array: rawDataTopic[RBUS_MAX_NAME_LENGTH = 256] ("rawdata.<event>", snprintf, bounded).
 * Scaffolding: RBUSLOG_* as no-ops, VERIFY_NULL as in rbus.c, elementNode / struct _rbusHandle = the layouts in common.h,
 * and renamed (#define) stand-ins: retrieveInstanceElement (the real one returns NULL for a NULL root, else strdup(name): a NULL name faults there), rbus_sendData
 * (records the call, reads exactly the given length of the data) and rbusCoreError_to_rbusError.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"
#include "rbuscore_types.h"

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)
#define RBUS_HWDL_TYPE_REGULAR 0xD0D0
#define VERIFY_NULL(T)          if(NULL == T){ RBUSLOG_WARN(#T" is NULL"); return RBUS_ERROR_INVALID_INPUT; }

std::vector<std::string> rpd_calls;
int rpd_send_rc = 0;
elementNode *rpd_el = NULL;
const void *rpd_data = NULL;
static unsigned rpd_sink;

#define retrieveInstanceElement harness_retrieveInstanceElement
static elementNode* harness_retrieveInstanceElement(elementNode* root, const char* elmentName)
{
    if (root == NULL) return NULL;
    char *copy = strdup(elmentName);   /* real: name = strdup(elmentName), NULL faults here */
    rpd_calls.push_back(std::string("retrieve:") + copy);
    free(copy);
    return rpd_el;
}
#define rbus_sendData harness_sendData
static rbusCoreError_t harness_sendData(const void* data, uint32_t dataLength, const char * topic)
{
    for (uint32_t i = 0; i < dataLength; i++) rpd_sink += ((const unsigned char *)data)[i];
    rpd_calls.push_back(std::string("send:") + topic + "|" + std::to_string(dataLength) + "|" + (data == rpd_data ? "d" : "?"));
    return (rbusCoreError_t)rpd_send_rc;
}
#define rbusCoreError_to_rbusError harness_core_to_rbus
static rbusError_t harness_core_to_rbus(rtError e) { return e == 0 ? RBUS_ERROR_SUCCESS : RBUS_ERROR_BUS_ERROR; }

/* --- copied verbatim --- */
extern "C" rbusError_t  rbusEvent_PublishRawData(
  rbusHandle_t          handle,
  rbusEventRawData_t*    eventData)
{
    struct _rbusHandle* handleInfo = (struct _rbusHandle*)handle;
    rbusError_t rc = RBUS_ERROR_SUCCESS;
    rbusCoreError_t err = RBUSCORE_SUCCESS;
    char rawDataTopic[RBUS_MAX_NAME_LENGTH] = {0};

    VERIFY_NULL(handle);
    VERIFY_NULL(eventData);

    if (handleInfo->m_handleType != RBUS_HWDL_TYPE_REGULAR)
        return RBUS_ERROR_INVALID_HANDLE;

    RBUSLOG_DEBUG("Publish RawData for %s", eventData->name);

    /*get the node and walk its subscriber list,
      publishing event to each subscriber*/
    elementNode* el = retrieveInstanceElement(handleInfo->elementRoot, eventData->name);

    if(!el)
    {
        RBUSLOG_WARN("Publish failed! retrieveElement return NULL for %s", eventData->name);
        return RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;
    }

    if(!el->subscriptions)/*nobody subscribed yet*/
    {
        return RBUS_ERROR_NOSUBSCRIBERS;
    }

    snprintf(rawDataTopic, RBUS_MAX_NAME_LENGTH, "rawdata.%s", eventData->name);
    err = rbus_sendData(eventData->rawData, eventData->rawDataLen, rawDataTopic);
    rbusError_t rcTmp = rbusCoreError_to_rbusError(err);
    if( rcTmp != RBUS_ERROR_SUCCESS)
	    RBUSLOG_WARN("rbus_sendData failed");    
    return rc;
}
