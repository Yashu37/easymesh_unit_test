/*
 * HANDLER: rbusTable_registerRow (ORIGINAL, no fix applied)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:4655 (made extern "C"). Local array: rowName[RBUS_MAX_NAME_LENGTH = 256], written by snprintf and checked with rc.
 * Scaffolding: RBUSLOG_* as no-ops, VERIFY_NULL as in rbus.c, struct _rbusHandle / elementNode = the layout in common.h, and two renamed (#define) stand-ins:
 * retrieveInstanceElement (tokenizes on '.' and looks the path up in the runner's element map) and registerTableRow (records table / alias / instNum and adds the new row
 * "<table><instNum as unsigned>" to the map, like the real instantiateTableRow does).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)
#define RBUS_HWDL_TYPE_REGULAR 0xD0D0
#define VERIFY_NULL(T)          if(NULL == T){ RBUSLOG_WARN(#T" is NULL"); return RBUS_ERROR_INVALID_INPUT; }

std::vector<std::string> rtreg_calls;
std::vector<std::pair<std::string, elementNode*> > rtreg_map;

static std::string rtreg_norm(const char* elmentName)
{
    std::string path; char* saveptr = NULL; char* name = strdup(elmentName);
    for (char* token = strtok_r(name, ".", &saveptr); token != NULL; token = strtok_r(NULL, ".", &saveptr)) { if (!path.empty()) path += "."; path += token; }
    free(name);
    return path;
}
#define retrieveInstanceElement harness_retrieveInstanceElement
static elementNode* harness_retrieveInstanceElement(elementNode* root, const char* elmentName)
{
    if (root == NULL) return NULL;
    std::string path = rtreg_norm(elmentName);
    for (size_t i = 0; i < rtreg_map.size(); i++) if (rtreg_map[i].first == path && !path.empty()) return rtreg_map[i].second;
    return NULL;
}
#define registerTableRow harness_registerTableRow
static void harness_registerTableRow(rbusHandle_t handle, elementNode* tableInstElem, char const* tableName, char const* aliasName, uint32_t instNum)
{
    (void)handle;
    rtreg_calls.push_back(std::string("reg:") + tableName + "|" + (aliasName ? aliasName : "(null)") + "|" + std::to_string(instNum));
    rtreg_map.push_back(std::make_pair(rtreg_norm((std::string(tableName) + std::to_string(instNum)).c_str()), tableInstElem));
}

/* --- copied verbatim --- */
extern "C" rbusError_t rbusTable_registerRow(
    rbusHandle_t handle,
    char const* tableName,
    uint32_t instNum,
    char const* aliasName)
{
    struct _rbusHandle* handleInfo = (struct _rbusHandle*)handle;
    char rowName[RBUS_MAX_NAME_LENGTH] = {0};
    int rc;

    VERIFY_NULL(handleInfo);
    VERIFY_NULL(tableName);

    if (handleInfo->m_handleType != RBUS_HWDL_TYPE_REGULAR)
        return RBUS_ERROR_INVALID_HANDLE;

    rc = snprintf(rowName, RBUS_MAX_NAME_LENGTH, "%s%d", tableName, instNum);
    if(rc < 0 || rc >= RBUS_MAX_NAME_LENGTH)
    {
        RBUSLOG_WARN("invalid table name %s", tableName);
        return RBUS_ERROR_INVALID_INPUT;
    }

    elementNode* rowInstElem = retrieveInstanceElement(handleInfo->elementRoot, rowName);
    elementNode* tableInstElem = retrieveInstanceElement(handleInfo->elementRoot, tableName);

    if(rowInstElem)
    {
        RBUSLOG_WARN("row already exists %s", rowName);
        return RBUS_ERROR_INVALID_INPUT;
    }

    if(!tableInstElem)
    {
        RBUSLOG_WARN("table does not exist %s", tableName);
        return RBUS_ERROR_INVALID_INPUT;
    }

    RBUSLOG_DEBUG("register table row %s", rowName);
    registerTableRow(handle, tableInstElem, tableName, aliasName, instNum);
    return RBUS_ERROR_SUCCESS;
}
