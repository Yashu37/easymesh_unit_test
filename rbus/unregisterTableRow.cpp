/*
 * HANDLER: unregisterTableRow (fixes 1-2 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:1305 (made non-static / extern "C" to be callable). Local array: tableName[RBUS_MAX_NAME_LENGTH = 256], written
 * only by snprintf (bounded). Scaffolding: RBUSLOG_* as no-ops, HANDLE_SUBS_MUTEX_LOCK / UNLOCK copied from rbus_handle.h, struct _rbusHandle / elementNode reduced to the
 * members used, valueChangeTableRowUpdate / rbusSubscriptions_onTableRowRemoved / deleteTableRow / rbusEvent_Publish renamed (#define) to stand-ins that read the
 * arguments like the real ones and record them; the deleteTableRow stand-in FREES the row (name and node) like freeElementNode, so a later use of the row is a
 * use-after-free for ASan. rbusValue_* / rbusObject_* are the real ones from librbus.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)

#define HANDLE_SUBS_MUTEX_LOCK(HANDLE)     \
{                                                                         \
  int err;                                                                \
  rbusHandle_t pTmp = (rbusHandle_t) HANDLE;                              \
  if((err = pthread_mutex_lock(&pTmp->handle_subsMutex)) != 0)                 \
  {                                                                       \
    RBUSLOG_ERROR("Error @ mutex lock.. Err=%d:%s ", err, strerror(err)); \
  }                                                                       \
}

#define HANDLE_SUBS_MUTEX_UNLOCK(HANDLE)   \
{                                                                           \
  int err;                                                                  \
  rbusHandle_t pTmp = (rbusHandle_t) HANDLE;                                \
  if((err = pthread_mutex_unlock(&pTmp->handle_subsMutex)) != 0)                 \
  {                                                                         \
    RBUSLOG_ERROR("Error @ mutex unlock.. Err=%d:%s ", err, strerror(err)); \
  }                                                                         \
}

std::vector<utr_call_t> utr_calls;
int utr_pub_rc = 0;

#define valueChangeTableRowUpdate harness_valueChangeTableRowUpdate
#define rbusSubscriptions_onTableRowRemoved harness_onTableRowRemoved
#define deleteTableRow harness_deleteTableRow
#define rbusEvent_Publish harness_Publish
typedef void *rbusSubscriptions_t;
static void harness_valueChangeTableRowUpdate(rbusHandle_t handle, elementNode* rowNode, bool added)
{
    (void)handle;
    if (rowNode) utr_calls.push_back({'V', std::string(rowNode->fullName), NULL, added ? 1 : 0, ""});   /* the real one walks the row's children */
}
static void harness_onTableRowRemoved(rbusSubscriptions_t subscriptions, elementNode* node)
{
    if (subscriptions == NULL) return;                    /* VERIFY_NULL(subscriptions) */
    utr_calls.push_back({'S', std::string(node->fullName), subscriptions, 0, ""});
}
static void harness_deleteTableRow(elementNode* rowNode)
{
    utr_calls.push_back({'D', std::string(rowNode->fullName), rowNode, 0, ""});
    free(rowNode->fullName); free(rowNode);               /* freeElementNode */
}
static rbusError_t harness_Publish(rbusHandle_t handle, rbusEvent_t* event)
{
    (void)handle;
    rbusValue_t v = rbusObject_GetValue(event->data, "rowName");
    utr_calls.push_back({'P', std::string(event->name), NULL, (int)event->type, std::string(rbusValue_GetString(v, NULL))});
    return (rbusError_t)utr_pub_rc;
}

/* --- copied verbatim --- */
extern "C" void unregisterTableRow (rbusHandle_t handle, elementNode* rowInstElem)
{
    struct _rbusHandle* handleInfo = (struct _rbusHandle*)handle;
    /* start fix 1 */
    if ((handle == NULL) || (rowInstElem == NULL)) {
        return;
    }
    /* end fix 1 */
    /* start fix 2 */   /* a row without a name or without its table cannot be unregistered: nothing is done, the row is not half removed */
    if ((rowInstElem->fullName == NULL) || (rowInstElem->parent == NULL)) {
        return;
    }
    /* end fix 2 */
    char* rowInstName = strdup(rowInstElem->fullName); /*must dup because we are deleting the instance*/
    elementNode* tableInstElem = rowInstElem->parent;

    RBUSLOG_DEBUG("[%s]", rowInstElem->fullName);

    /*update ValueChange before rbusSubscriptions_onTableRowRemoved */
    valueChangeTableRowUpdate(handle, rowInstElem, false);

    HANDLE_SUBS_MUTEX_LOCK(handle);
    rbusSubscriptions_onTableRowRemoved(handleInfo->subscriptions, rowInstElem);
    HANDLE_SUBS_MUTEX_UNLOCK(handle);

    deleteTableRow(rowInstElem);

    /*send OBJECT_DELETED event after we delete the row*/
    {
        rbusEvent_t event = {0};
        rbusError_t respub;
        rbusValue_t rowNameVal;
        rbusObject_t data;
        char tableName[RBUS_MAX_NAME_LENGTH];

        /*must end the table name with a dot(.)*/
        snprintf(tableName, RBUS_MAX_NAME_LENGTH, "%s.", tableInstElem->fullName);

        rbusValue_Init(&rowNameVal);
        rbusValue_SetString(rowNameVal, rowInstName);

        rbusObject_Init(&data, NULL);
        rbusObject_SetValue(data, "rowName", rowNameVal);

        event.name = tableName;
        event.data = data;
        event.type = RBUS_EVENT_OBJECT_DELETED;
        RBUSLOG_INFO("publishing ObjectDeleted table=%s rowName=%s", tableInstElem->fullName, rowInstName);
        respub = rbusEvent_Publish(handle, &event);

        rbusValue_Release(rowNameVal);
        rbusObject_Release(data);
        free(rowInstName);

        if(respub != RBUS_ERROR_SUCCESS && respub != RBUS_ERROR_NOSUBSCRIBERS)
        {
            RBUSLOG_WARN("failed to publish ObjectDeleted event err:%d", respub);
        }
    }
}
