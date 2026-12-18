/*
 * HANDLER: _get_recursive_partialpath_handler (fixes 1-2 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:1762, together with the helper it calls, _convert_reg_name_to_instance_name (rbus.c:1692), which
 * writes into the function's local arrays instanceName[RBUS_MAX_NAME_LENGTH = 256] with no bound. Local arrays: instanceName[256] (table getHandler branch and
 * property branch), partialPath[256] (snprintf, bounded). Scaffolding: RBUSLOG_* as no-ops, ELM_PRIVATE_LOCK / UNLOCK copied from rbus_element.h, elementNode =
 * the real layout (common.h), the function made extern "C". rbusProperty_* are the real ones from librbus; the getHandler / tableSyncHandler callbacks are runner stand-ins
 * that record the name they were given.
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

/* --- copied verbatim --- */
static char const* _convert_reg_name_to_instance_name(char const* registrationName, char const* query, char* buffer)
{
    int idx = 0;
    char const* preg = registrationName;
    char const* pinst= query;
    /* start fix 1 */   /* every callers' buffer is char[RBUS_MAX_NAME_LENGTH]: never write more than RBUS_MAX_NAME_LENGTH - 1 characters plus the NUL */
#define CONVERT_PUT(C) do { char put_c_ = (C); if (idx < RBUS_MAX_NAME_LENGTH - 1) buffer[idx++] = put_c_; } while (0)   /* (C) is evaluated once even when the buffer is full: it advances the input pointer */
    /* end fix 1 */

    while(*preg != 0 && *pinst != 0)
    {
        while(*preg == *pinst)
        {
            CONVERT_PUT(*preg);
            preg++;
            pinst++;
        }

        if(*preg == '{')
        {
            while(*pinst && *pinst != '.')
                CONVERT_PUT(*pinst++);

            while(*preg && *preg != '.')
                preg++;
        }

        if(*pinst == 0) /*end of partial path but continue to write out the full name of child*/
        {
            while(*preg)
            {
                CONVERT_PUT(*preg++);
            }
        }
    }
    buffer[idx] = 0;
#undef CONVERT_PUT

    RBUSLOG_DEBUG(" _convert_reg_name_to_instance_name");
    RBUSLOG_DEBUG("   reg: %s", registrationName);
    RBUSLOG_DEBUG(" query: %s", query);
    RBUSLOG_DEBUG(" final: %s", buffer);

    return buffer;
}

extern "C" void _get_recursive_partialpath_handler(elementNode* node, char const* query, rbusHandle_t handle, const char* pRequestingComp, rbusProperty_t properties, int *pCount, int level)
{
    rbusGetHandlerOptions_t options;
    memset(&options, 0, sizeof(options));

    /* Update the Get Handler input options */
    options.requestingComponent = pRequestingComp;

    /* start fix 2 */
    if (pCount == NULL) {
        return;
    }
    /* end fix 2 */

    RBUSLOG_DEBUG("%*s_get_recursive_partialpath_handler node=%s type=%d query=%s", level*4, " ", node ? node->fullName : "NULL", node ? node->type : 0, query ? query : "NULL");

    if (node != NULL)
    {
        if(node->type == RBUS_ELEMENT_TYPE_TABLE)
        {
            /*if table getHandler, then pass the query to it and stop recursion*/
            if (node->cbTable.getHandler)
            {
                rbusError_t result;
                rbusProperty_t tmpProperties;
                char instanceName[RBUS_MAX_NAME_LENGTH];
                char partialPath[RBUS_MAX_NAME_LENGTH];

                snprintf(partialPath, RBUS_MAX_NAME_LENGTH-1, "%s.",
                    query ? _convert_reg_name_to_instance_name(node->fullName, query, instanceName) : node->fullName);

                RBUSLOG_DEBUG("%*s_get_recursive_partialpath_handler calling table getHandler partialPath=%s", level*4, " ", partialPath);

                rbusProperty_Init(&tmpProperties, partialPath, NULL);

                ELM_PRIVATE_LOCK(node);
                result = node->cbTable.getHandler(handle, tmpProperties, &options);
                ELM_PRIVATE_UNLOCK(node);

                if (result == RBUS_ERROR_SUCCESS )
                {
                    int count = rbusProperty_Count(tmpProperties);

                    RBUSLOG_DEBUG("%*s_get_recursive_partialpath_handler table getHandler returned %d properties", level*4, " ", count-1);

                    /*the first property is just the partialPath we passed in */
                    if(count > 1)
                    {
                        /*take the second property, which is a list*/
                        rbusProperty_Append(properties, rbusProperty_GetNext(tmpProperties));
                        *pCount += count - 1;
                    }
                }
                else
                {
                    RBUSLOG_DEBUG("%*s_get_recursive_partialpath_handler table getHandler failed rc=%d", level*4, " ", result);
                }

                rbusProperty_Release(tmpProperties);
                return;
            }
            else if (node->cbTable.tableSyncHandler)
            {
                ELM_PRIVATE_LOCK(node);
                node->cbTable.tableSyncHandler(handle, node->fullName);
                ELM_PRIVATE_UNLOCK(node);
            }
        }

        elementNode* child = node->child;

        while(child)
        {
            if(child->type != RBUS_ELEMENT_TYPE_TABLE && child->cbTable.getHandler)
            {
                rbusError_t result;
                char instanceName[RBUS_MAX_NAME_LENGTH];
                rbusProperty_t tmpProperties;

                RBUSLOG_DEBUG("%*s_get_recursive_partialpath_handler calling property getHandler node=%s", level*4, " ", child->fullName);

                rbusProperty_Init(&tmpProperties, query ? _convert_reg_name_to_instance_name(child->fullName, query, instanceName) : child->fullName, NULL);
                ELM_PRIVATE_LOCK(child);
                result = child->cbTable.getHandler(handle, tmpProperties, &options);
                ELM_PRIVATE_UNLOCK(child);
                if (result == RBUS_ERROR_SUCCESS)
                {
                    rbusProperty_Append(properties, tmpProperties);
                    *pCount += 1;
                }
                rbusProperty_Release(tmpProperties);
            }
            /*recurse into children that are not row templates without table getHandler*/
            else if(child->child && !(child->parent->type == RBUS_ELEMENT_TYPE_TABLE && strcmp(child->name, "{i}") == 0 && child->cbTable.getHandler == NULL) )
            {
                RBUSLOG_DEBUG("%*s_get_recursive_partialpath_handler recurse into %s", level*4, " ", child->fullName);
                _get_recursive_partialpath_handler(child, query, handle, pRequestingComp, properties, pCount, level+1);
            }
            else
            {
                RBUSLOG_DEBUG("%*s_get_recursive_partialpath_handler skipping %s", level*4, " ", child->fullName);
            }

            child = child->nextSibling;
        }
    }
}
