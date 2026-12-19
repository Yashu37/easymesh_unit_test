/*
 * HANDLER: _get_recursive_wildcard_handler_internal (fixes 1-2 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:1863 (made extern "C"). Local arrays: instanceName[RBUS_MAX_NAME_LENGTH = 256] (copy of the name,
 * indexed with length = strlen - 1) and wildcardName[256] (snprintf, bounded). Scaffolding: RBUSLOG_* as no-ops, ELM_PRIVATE_LOCK / UNLOCK copied from rbus_element.h,
 * elementNode / struct _rbusHandle = the layout in common.h, retrieveInstanceElementEx renamed (#define) to a stand-in that tokenizes the name on '.' like the real one, looks the
 * path up in the runner's element map and records (name, syncTables). _get_recursive_partialpath_handler is the harness copy of the previous function (own object); the
 * getHandler / tableSyncHandler callbacks are the runner stand-ins that record the name they were given. rbusProperty_* are the real ones from librbus.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)

#define ELM_PRIVATE_LOCK(ELM)      \
{                                                                         \
  int err;                                                                \
  elementNode *pTmp = (elementNode*) ELM;                                 \
  if((err = pthread_mutex_lock(&pTmp->elmMutex)) != 0)                    \
  {                                                                       \
    RBUSLOG_ERROR("Error @ mutex lock.. Err=%d:%s ", err, strerror(err)); \
  }                                                                       \
}

#define ELM_PRIVATE_UNLOCK(ELM)      \
{                                                                           \
  int err;                                                                  \
  elementNode *pTmp = (elementNode*) ELM;                                   \
  if((err = pthread_mutex_unlock(&pTmp->elmMutex)) != 0)                    \
  {                                                                         \
    RBUSLOG_ERROR("Error @ mutex unlock.. Err=%d:%s ", err, strerror(err)); \
  }                                                                         \
}

std::vector<std::pair<std::string, int> > wcd_lookups;
std::vector<std::pair<std::string, elementNode*> > wcd_map;

#define retrieveInstanceElementEx harness_retrieveInstanceElementEx
static elementNode* harness_retrieveInstanceElementEx(rbusHandle_t handle, elementNode* root, const char* elmentName, bool syncTables)
{
    (void)handle;
    wcd_lookups.push_back(std::make_pair(std::string(elmentName), (int)syncTables));
    if (root == NULL) return NULL;
    std::string path; char* saveptr = NULL; char* name = strdup(elmentName);
    for (char* token = strtok_r(name, ".", &saveptr); token != NULL; token = strtok_r(NULL, ".", &saveptr)) { if (!path.empty()) path += "."; path += token; }
    free(name);
    for (size_t i = 0; i < wcd_map.size(); i++) if (wcd_map[i].first == path && !path.empty()) return wcd_map[i].second;
    return NULL;
}

/* --- copied verbatim --- */
extern "C" rbusError_t _get_recursive_wildcard_handler_internal (rbusHandle_t handle, char const *parameterName, const char* pRequestingComp, rbusProperty_t properties, int *pCount, bool syncParents)
{
    /* start fix 1 */
    if ((handle == NULL) || (pCount == NULL) || (parameterName == NULL)) {
        return RBUS_ERROR_INVALID_INPUT;
    }
    /* end fix 1 */
    struct _rbusHandle* handleInfo = (struct _rbusHandle*)handle;
    rbusError_t result = RBUS_ERROR_SUCCESS;
    elementNode* el = NULL;
    elementNode* child = NULL;

    char instanceName[RBUS_MAX_NAME_LENGTH];
    char wildcardName[RBUS_MAX_NAME_LENGTH];
    char* tmpPtr = NULL;

    /* Update the Get Handler input options */
    rbusGetHandlerOptions_t options;
    options.requestingComponent = pRequestingComp;

    /* Have the backup of given name */
    snprintf(instanceName, RBUS_MAX_NAME_LENGTH, "%s", parameterName);
    int length = strlen(instanceName) - 1;

    /* start fix 2 */   /* original: if ((instanceName[length] == '*') && (instanceName[length-1] == '.')) : length is -1 for "" and 0 for "*", instanceName[-1] is read */
    if ((length >= 1) && (instanceName[length] == '*') && (instanceName[length-1] == '.'))
    /* end fix 2 */
    {
        instanceName[length] = '\0';
        length--;
    }

    /* Identify whether it is wildcard or partial path */
    tmpPtr = strstr(instanceName, "*");
    if (tmpPtr)
    {
        tmpPtr[0] = '\0';
        tmpPtr++;

        el = retrieveInstanceElementEx(handle, handleInfo->elementRoot, instanceName, syncParents);
        if (!el)
            return RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;

        else if(el->type != RBUS_ELEMENT_TYPE_TABLE)
            return RBUS_ERROR_ACCESS_NOT_ALLOWED;

        if (el->cbTable.tableSyncHandler)
        {
            ELM_PRIVATE_LOCK(el);
            el->cbTable.tableSyncHandler(handle, el->fullName);
            ELM_PRIVATE_UNLOCK(el);
        }

        child = el->child;
        while(child)
        {
            if(strcmp(child->name, "{i}") != 0)
            {
                snprintf (wildcardName, RBUS_MAX_NAME_LENGTH, "%s%s%s", instanceName, child->name, tmpPtr);
                result = _get_recursive_wildcard_handler_internal(handle, wildcardName, pRequestingComp, properties, pCount, false);
                if (result != RBUS_ERROR_SUCCESS)
                {
                    RBUSLOG_WARN("Something went wrong while retriving the datamodel value...");
                    break;
                }
            }
            child = child->nextSibling;
        }
    }
    /* start fix 2 */   /* original: else if (instanceName[length] == '.') */
    else if ((length >= 0) && (instanceName[length] == '.'))
    /* end fix 2 */
    {
        int hasInstance = 1;
        el = retrieveInstanceElementEx(handle, handleInfo->elementRoot, instanceName, syncParents);
        if(el)
        {
            if(strstr(el->fullName, "{i}"))
                hasInstance = 0;
            _get_recursive_partialpath_handler(el, hasInstance ? NULL : parameterName, handle, pRequestingComp, properties, pCount, 0);
        }
        else
            result = RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;
    }
    else
    {
        child = retrieveInstanceElementEx(handle, handleInfo->elementRoot, instanceName, false);
        if (!child)
            return RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;

        if(child->type != RBUS_ELEMENT_TYPE_TABLE && child->cbTable.getHandler)
        {
            rbusError_t result;
            rbusProperty_t tmpProperties;
            rbusProperty_Init(&tmpProperties, instanceName, NULL);
            ELM_PRIVATE_LOCK(child);
            result = child->cbTable.getHandler(handle, tmpProperties, &options);
            ELM_PRIVATE_UNLOCK(child);
            if (result == RBUS_ERROR_SUCCESS)
            {
                rbusProperty_Append(properties, tmpProperties);
                *pCount += 1;
            }
            rbusProperty_Release(tmpProperties);
            return result;
        }
    }
    return result;
}
