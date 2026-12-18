/*
 * HANDLER: _subscribe_callback_handler (fixes 1-2 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:2579 (made extern "C"). Local arrays: fullName[256] and row_instance[256] in the table branch, both written by snprintf
 * (bounded). Scaffolding: RBUSLOG_* as no-ops, ELM_PRIVATE_LOCK / UNLOCK copied from rbus_element.h, METHOD_SUBSCRIBE / MAX_METHOD_NAME_LENGTH as in rbuscore, elementNode / struct
 * _rbusHandle = the layout in common.h, and four renamed (#define) stand-ins: retrieveInstanceElementEx (tokenizes on '.' and looks the path up in the runner's element map),
 * subscribeHandlerImpl, get_recursive_wildcard_handler and _get_parameter_names_handler (record their arguments, return what the runner scripted). rbusMessage_*, rbusProperty_*,
 * rbusObject_*, rbusFilter_InitFromMessage and rbusEventData_appendToMessage are the real ones from librbus / librbuscore.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"
#include "rbuscore_message.h"
#include "rbuscore_types.h"

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)
#define MAX_METHOD_NAME_LENGTH 64

#define ELM_PRIVATE_LOCK(ELM)      \
{                                                                         \
  int err;                                                                \
  elementNode *pTmp = (elementNode*) ELM;                                 \
  if((err = pthread_mutex_lock(&pTmp->elmMutex)) != 0)                    \
  {                                                                       \
  }                                                                       \
}

#define ELM_PRIVATE_UNLOCK(ELM)      \
{                                                                           \
  int err;                                                                  \
  elementNode *pTmp = (elementNode*) ELM;                                   \
  if((err = pthread_mutex_unlock(&pTmp->elmMutex)) != 0)                    \
  {                                                                         \
  }                                                                         \
}

extern "C" void rbusFilter_InitFromMessage(rbusFilter_t* filter, rbusMessage msg);
extern "C" void rbusEventData_appendToMessage(rbusEvent_t* event, rbusFilter_t filter, uint32_t interval, uint32_t duration, int32_t componentId, rbusMessage msg);

std::vector<ssc_call_t> ssc_calls;
std::vector<std::pair<std::string, elementNode*> > ssc_map;
int ssc_impl_rc = 0, ssc_rows = 0, ssc_wc_count = 0, ssc_gh = 0; unsigned ssc_subid = 0;

extern "C" rbusError_t ssc_get(rbusHandle_t h, rbusProperty_t p, rbusGetHandlerOptions_t *o)
{
    (void)h; ssc_calls.push_back({'G', std::string(rbusProperty_GetName(p)), o->requestingComponent ? o->requestingComponent : "(null)"});
    if (ssc_gh == 2) return (rbusError_t)5;
    if (ssc_gh == 0) { rbusValue_t v; rbusValue_Init(&v); rbusValue_SetInt32(v, 42); rbusProperty_SetValue(p, v); rbusValue_Release(v); }
    return RBUS_ERROR_SUCCESS;
}

#define retrieveInstanceElementEx harness_retrieveInstanceElementEx
static elementNode* harness_retrieveInstanceElementEx(rbusHandle_t handle, elementNode* root, const char* elmentName, bool syncTables)
{
    (void)handle; (void)syncTables;
    if (root == NULL) return NULL;
    std::string path; char* saveptr = NULL; char* name = strdup(elmentName);
    for (char* token = strtok_r(name, ".", &saveptr); token != NULL; token = strtok_r(NULL, ".", &saveptr)) { if (!path.empty()) path += "."; path += token; }
    free(name);
    for (size_t i = 0; i < ssc_map.size(); i++) if (ssc_map[i].first == path && !path.empty()) return ssc_map[i].second;
    return NULL;
}

#define subscribeHandlerImpl harness_subscribeHandlerImpl
static int harness_subscribeHandlerImpl(rbusHandle_t handle, bool added, elementNode* el, char const* eventName, const char* listener, int32_t componentId, int32_t interval, int32_t duration, rbusFilter_t filter, int rawData, uint32_t* subscriptionId)
{
    (void)handle;
    ssc_calls.push_back({'I', std::string(eventName), std::string(listener) + "|" + std::to_string((int)added) + "|" + el->fullName + "|" + std::to_string(componentId) + "|" + std::to_string(interval) + "|" + std::to_string(duration) + "|" + (filter ? "F" : "-") + "|" + std::to_string(rawData)});
    *subscriptionId = ssc_subid;
    return ssc_impl_rc;
}

#define get_recursive_wildcard_handler harness_get_recursive_wildcard_handler
static rbusError_t harness_get_recursive_wildcard_handler(rbusHandle_t handle, char const *parameterName, const char* pRequestingComp, rbusProperty_t properties, int *pCount)
{
    (void)handle; (void)properties;
    ssc_calls.push_back({'W', std::string(parameterName), pRequestingComp ? pRequestingComp : "(null)"});
    *pCount = ssc_wc_count;
    return RBUS_ERROR_SUCCESS;
}

#define _get_parameter_names_handler harness_get_parameter_names_handler
static void harness_get_parameter_names_handler(rbusHandle_t handle, rbusMessage request, rbusMessage *response)
{
    (void)handle;
    char const *nm = NULL; int32_t depth = 0, flag = 0;
    rbusMessage_GetString(request, &nm); rbusMessage_GetInt32(request, &depth); rbusMessage_GetInt32(request, &flag);
    ssc_calls.push_back({'T', std::string(nm), std::to_string(depth) + "," + std::to_string(flag)});
    rbusMessage_Init(response);
    rbusMessage_SetInt32(*response, 0);
    rbusMessage_SetInt32(*response, ssc_rows);
    for (int i = 0; i < ssc_rows; i++) { rbusMessage_SetInt32(*response, i + 1); rbusMessage_SetString(*response, "alias"); }
}

/* --- copied verbatim --- */
extern "C" void _subscribe_callback_handler (rbusHandle_t handle, rbusMessage request, rbusMessage* response, char const* method)
{
    const char * sender = NULL;
    const char * event_name = NULL;
    int has_payload = 0;
    rbusMessage payload = NULL;
    int publishOnSubscribe = 0;
    int rawData = 0;
    struct _rbusHandle* handleInfo = handle;
    int32_t componentId = 0;
    int32_t interval = 0;
    int32_t duration = 0;
    uint32_t subscriptionId = 0;
    rbusFilter_t filter = NULL;
    elementNode* el = NULL;
    rbusError_t ret = RBUS_ERROR_SUCCESS;

    /* start fix 1 */
    if (response == NULL) {
        return;
    }
    /* end fix 1 */
    rbusMessage_Init(response);

    /* start fix 2 */
    if ((handle == NULL) || (request == NULL) || (method == NULL)) {
        rbusMessage_SetInt32(*response, RBUSCORE_ERROR_INVALID_PARAM);
        return;
    }
    /* end fix 2 */

    if((RT_OK == rbusMessage_GetString(request, &event_name)) &&
        (RT_OK == rbusMessage_GetString(request, &sender)))
    {
        /*Extract arguments*/
        if((NULL == sender) || (NULL == event_name))
        {
            RBUSLOG_ERROR("Malformed subscription request. Sender: %s. Event: %s.", sender, event_name);
            rbusMessage_SetInt32(*response, RBUSCORE_ERROR_INVALID_PARAM);
        }
        else
        {
            rbusMessage_GetInt32(request, &has_payload);
            if(has_payload)
                rbusMessage_GetMessage(request, &payload);
            if(payload)
            {
                int hasFilter = 0;
                rbusMessage_GetInt32(payload, &componentId);
                rbusMessage_GetInt32(payload, &interval);
                rbusMessage_GetInt32(payload, &duration);
                rbusMessage_GetInt32(payload, &hasFilter);
                if(hasFilter)
                {
                    rbusFilter_InitFromMessage(&filter, payload);
                }
            }
            else
            {
                RBUSLOG_ERROR("payload missing in subscribe request for event %s from %s", event_name, sender);
            }

            el = retrieveInstanceElementEx(handle, handleInfo->elementRoot, event_name, true);

            if (!el)
            {
                RBUSLOG_ERROR("%s - Event Not Found", event_name);
                ret = RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;
            }
            else if(el->type == RBUS_ELEMENT_TYPE_TABLE && event_name[strlen(event_name)-1] != '.')
            {
                RBUSLOG_ERROR("Invalid event_name: %s, Element Table Subscription should end with '.'", event_name);
                ret = RBUS_ERROR_INVALID_EVENT;
            }

            int added = strncmp(method, METHOD_SUBSCRIBE, MAX_METHOD_NAME_LENGTH) == 0 ? 1 : 0;

            rbusMessage_GetInt32(request, &publishOnSubscribe);
            rbusMessage_GetInt32(request, &rawData);
            if(ret == RBUS_ERROR_SUCCESS)
            {
                ret = subscribeHandlerImpl(handle, added, el, event_name, sender, componentId, interval, duration, filter, rawData, &subscriptionId);
            }
            rbusMessage_SetInt32(*response, ret);

            if(publishOnSubscribe && ret == RBUS_ERROR_SUCCESS)
            {
                rbusEvent_t event = {0};
                rbusObject_t data = NULL;
                char *tmpptr = NULL;
                rbusProperty_t tmpProperties = NULL;
                rbusError_t err = RBUS_ERROR_SUCCESS;
                int actualCount = 0;
                rbusObject_Init(&data, NULL);
                /* wildcard */
                tmpptr= strchr(event_name, '*');
                if(tmpptr)
                {
                    rbusProperty_t tmpProperties = NULL;
                    rbusProperty_Init(&tmpProperties, "numberOfEntries", NULL);
                    get_recursive_wildcard_handler(handleInfo, event_name,
                            "initialValue", tmpProperties, &actualCount);
                    rbusProperty_SetInt32(tmpProperties, actualCount);
                    rbusObject_SetProperty(data, tmpProperties);
                }
                else if(el->type == RBUS_ELEMENT_TYPE_TABLE)
                {
                    rbusMessage tableRequest = NULL;
                    rbusMessage tableResponse = NULL;
                    int tableRet = 0;
                    int count = 0;
                    int i = 0;

                    rbusMessage_Init(&tableRequest);
                    rbusMessage_SetString(tableRequest, event_name);
                    rbusMessage_SetInt32(tableRequest, -1);
                    rbusMessage_SetInt32(tableRequest, 1);
                    _get_parameter_names_handler(handle, tableRequest, &tableResponse);
                    rbusMessage_GetInt32(tableResponse, &tableRet);
                    rbusMessage_GetInt32(tableResponse, &count);
                    rbusProperty_Init(&tmpProperties, "numberOfEntries", NULL);
                    rbusProperty_SetInt32(tmpProperties, count);
                    for(i = 0; i < count; ++i)
                    {
                        int32_t instNum = 0;
                        char fullName[RBUS_MAX_NAME_LENGTH] = {0};
                        char row_instance[RBUS_MAX_NAME_LENGTH] = {0};
                        char const* alias = NULL;

                        rbusMessage_GetInt32(tableResponse, &instNum);
                        rbusMessage_GetString(tableResponse, &alias);
                        snprintf(fullName, RBUS_MAX_NAME_LENGTH, "%s%d.", event_name, instNum);
                        snprintf(row_instance, RBUS_MAX_NAME_LENGTH, "path%d", instNum);
                        rbusProperty_AppendString(tmpProperties, row_instance, fullName);
                    }
                    rbusMessage_Release(tableRequest);
                    rbusMessage_Release(tableResponse);
                    rbusObject_SetProperty(data, tmpProperties);
                }
                else
                {
                    if(el->cbTable.getHandler)
                    {
                        rbusValue_t val = NULL;
                        rbusGetHandlerOptions_t options;
                        memset(&options, 0, sizeof(options));

                        options.requestingComponent = handleInfo->componentName;
                        rbusProperty_Init(&tmpProperties, event_name, NULL);
                        ELM_PRIVATE_LOCK(el);
                        err = el->cbTable.getHandler(handle, tmpProperties, &options);
                        ELM_PRIVATE_UNLOCK(el);
                        val = rbusProperty_GetValue(tmpProperties);
                        rbusObject_SetValue(data, "initialValue", val);
                    }
                    else
                    {
                        err = RBUS_ERROR_INVALID_OPERATION;
                        rbusMessage_SetInt32(*response, 0); /* No initial value returned, as get handler is not present */
                        RBUSLOG_WARN("Get handler does not exist %s", event_name);
                    }
                }
                if (err == RBUS_ERROR_SUCCESS)
                {
                    event.name = event_name;
                    event.type = RBUS_EVENT_INITIAL_VALUE;
                    event.data = data;
                    rbusMessage_SetInt32(*response, 1); /* Based on this value initial value will be published to the consumer in
                                                           rbusEvent_SubscribeWithRetries() function call */
                    rbusEventData_appendToMessage(&event, filter, interval, duration, componentId, *response);
                    rbusProperty_Release(tmpProperties);
                }
                rbusObject_Release(data);
            }
            if(payload)
            {
                if(filter)
                {
                    rbusFilter_Release(filter);
                }
                rbusMessage_Release(payload);
            }
            rbusMessage_SetInt32(*response, subscriptionId);
        }
    }
}
