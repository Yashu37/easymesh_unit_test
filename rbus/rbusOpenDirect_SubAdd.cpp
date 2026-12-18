/*
 * HANDLER: rbusOpenDirect_SubAdd (fixes 1-2 applied, start fix N / end fix N markers; the spec_ rows are left as the original behaves)
 *
 * Copied verbatim from rbus (develop @ a8c1f2f base 1cd3abd) src/rbus/rbus.c:339. Local array: rawDataTopic[RBUS_MAX_NAME_LENGTH = 256], filled only by
 * snprintf (bounded) and cleared with memset(strlen). Scaffolding: rbusEventSubscriptionInternal_t (rbus.c:114), RBUSLOG_* as no-ops, the three
 * rbusMessage_* library calls renamed (#define) to stand-ins that record topic / id / user data and return the result scripted by the runner (the real ones need
 * a running rtrouted; HasListener / RemoveListener / AddPrivateListener read the handle like the real ones), _subscribe_rawdata_handler as a dummy.
 * rtVector is the real one from librtMessage.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rbusOpenDirect_SubAdd.h"

#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)

std::vector<rod_call_t> rod_calls;
int rod_has = 0, rod_rm_rc = 0, rod_add_rc = 0;

static void _subscribe_rawdata_handler(rbusHandle_t handle, void *message, void *userData) { (void)handle; (void)message; (void)userData; }
typedef void (*rbusMessageHandler_t)(rbusHandle_t, void *, void *);

#define rbusMessage_HasListener harness_HasListener
#define rbusMessage_RemoveListener harness_RemoveListener
#define rbusMessage_AddPrivateListener harness_AddPrivateListener
static int harness_HasListener(rbusHandle_t handle, char const* expression)
{
    volatile void *cb = ((struct rod_handle *)handle)->messageCallbacks; (void)cb;   /* the real call dereferences the handle */
    rod_calls.push_back({'H', std::string(expression), 0, NULL});
    return rod_has;
}
static rbusError_t harness_RemoveListener(rbusHandle_t handle, char const* expression, uint32_t subscriptionId)
{
    volatile void *cb = ((struct rod_handle *)handle)->messageCallbacks; (void)cb;
    rod_calls.push_back({'R', std::string(expression), subscriptionId, NULL});
    return (rbusError_t)rod_rm_rc;
}
static rbusError_t harness_AddPrivateListener(rbusHandle_t handle, char const* expression, rbusMessageHandler_t handler, void* userData, uint32_t subscriptionId)
{
    volatile void *cb = ((struct rod_handle *)handle)->messageCallbacks; (void)cb; (void)handler;
    rod_calls.push_back({'A', std::string(expression), subscriptionId, userData});
    return (rbusError_t)rod_add_rc;
}

/* --- copied verbatim --- */
extern "C" rbusError_t rbusOpenDirect_SubAdd(rbusHandle_t handle, rtVector eventSubs, char const* eventName)
{
    size_t i;
    char rawDataTopic[RBUS_MAX_NAME_LENGTH] = {0};
    rbusEventSubscriptionInternal_t* subInternal = NULL;
    rbusError_t errorcode = RBUS_ERROR_SUCCESS;

    /* start fix 1 */
    if ((handle == NULL) || (eventName == NULL)) {
        return RBUS_ERROR_INVALID_INPUT;
    }
    /* end fix 1 */
    for(i=0; i < rtVector_Size(eventSubs); ++i)
    {
        subInternal = (rbusEventSubscriptionInternal_t*)rtVector_At(eventSubs, i);
        /* start fix 2 */   /* original: if(subInternal && !strcmp(subInternal->sub->eventName, eventName)) */
        if(subInternal && subInternal->sub && subInternal->sub->eventName && !strcmp(subInternal->sub->eventName, eventName))
        /* end fix 2 */
        {
            if(subInternal->rawData)
                snprintf(rawDataTopic, RBUS_MAX_NAME_LENGTH, "rawdata.%s", subInternal->sub->eventName);
            else
                snprintf(rawDataTopic, RBUS_MAX_NAME_LENGTH, "%d.%s", subInternal->subscriptionId, subInternal->sub->eventName);

            if(rbusMessage_HasListener(handle, rawDataTopic))
            {
                errorcode = rbusMessage_RemoveListener(handle, rawDataTopic, subInternal->subscriptionId);
                if (errorcode != RBUS_ERROR_SUCCESS)
                {
                    RBUSLOG_WARN("rbusMessage_RemoveListener failed err:%d", errorcode);
                }
            }
            memset(rawDataTopic, '\0', strlen(rawDataTopic));
            snprintf(rawDataTopic, RBUS_MAX_NAME_LENGTH, "%s", subInternal->sub->eventName);
            if(subInternal->rawData)
            {
                errorcode = rbusMessage_AddPrivateListener(handle, rawDataTopic, _subscribe_rawdata_handler, (void *)(subInternal->sub), subInternal->subscriptionId);
            }
            if(errorcode != RBUS_ERROR_SUCCESS)
            {
                RBUSLOG_ERROR("rbusMessage_AddPrivateListener failed err: %d", errorcode);
            }
        }
    }
    return errorcode;
}
