/*
 * HANDLER: _get_parameter_names_recurse (fix 1 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:2133 (made extern "C"). Local array: objectName[RBUS_MAX_NAME_LENGTH = 256], written only by snprintf (bounded).
 * Scaffolding: ELM_PRIVATE_LOCK / UNLOCK copied from rbus_element.h, elementNode = the real layout (common.h). rbusMessage_* are the real ones from librbuscore (the runner reads the
 * message back with ToBytes / FromBytes); the tableSyncHandler is the runner stand-in that records the table name.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"
#include "rbuscore_message.h"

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

/* --- copied verbatim --- */
extern "C" void _get_parameter_names_recurse(rbusHandle_t handle, elementNode* el, int* count, rbusMessage response, int requestedDepth, int currentDepth, bool syncTables)
{
    /* start fix 1 */
    if (el == NULL) {
        return;
    }
    /* end fix 1 */
    int absDepth = abs(requestedDepth);

    if(requestedDepth >= 0 || absDepth == currentDepth)
    {
        if(count)
        {
            (*count)++;
        }
        else if(response)
        {
            uint32_t access = 0;
            char objectName[RBUS_MAX_NAME_LENGTH];

            if(el->cbTable.getHandler)
                access |= RBUS_ACCESS_GET;
            if(el->cbTable.setHandler)
                access |= RBUS_ACCESS_SET;
            if(el->cbTable.tableAddRowHandler)
                access |= RBUS_ACCESS_ADDROW;
            if(el->cbTable.tableRemoveRowHandler)
                access |= RBUS_ACCESS_REMOVEROW;
            if(el->cbTable.eventSubHandler)
                access |= RBUS_ACCESS_SUBSCRIBE;
            if(el->cbTable.methodHandler)
                access |= RBUS_ACCESS_INVOKE;

            /*rows must show read-write access to be ccsp compatible*/
            if(el->type == 0 && el->parent && el->parent->type == RBUS_ELEMENT_TYPE_TABLE)
            {
                access |= RBUS_ACCESS_GET | RBUS_ACCESS_SET;
            }

            /*objects must end with a dot to be ccsp compatible*/
            if(el->type == 0 || el->type == RBUS_ELEMENT_TYPE_TABLE)
            {
                snprintf(objectName, RBUS_MAX_NAME_LENGTH, "%s.", el->fullName);
                rbusMessage_SetString(response, objectName);
            }
            else
            {
                rbusMessage_SetString(response, el->fullName);
            }
            rbusMessage_SetInt32(response, el->type);
            rbusMessage_SetInt32(response, access);
        }
    }

    if(currentDepth < absDepth)
    {
        elementNode* child;

        if (syncTables && el->type == RBUS_ELEMENT_TYPE_TABLE && el->cbTable.tableSyncHandler)
        {
            ELM_PRIVATE_LOCK(el);
            el->cbTable.tableSyncHandler(handle, el->fullName);
            ELM_PRIVATE_UNLOCK(el);
        }

        child = el->child;
        while(child)
        {
            if( !(child->type == RBUS_ELEMENT_TYPE_TABLE && child->cbTable.getHandler) && /*TODO table with get handler */
                !(el->type == RBUS_ELEMENT_TYPE_TABLE && strcmp(child->name, "{i}") == 0))/*if not a table row template*/
            {
                _get_parameter_names_recurse(handle, child, count, response, requestedDepth, currentDepth+1, syncTables);
            }
            child = child->nextSibling;
        }
    }
}
