/*
 * HANDLER: instantiateTableRow (fixes 1-2 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rbus/rbus_element.c:980 (made extern "C"), together with duplicateNode
 * (rbus_element.c:912, static there and here, renamed it_duplicateNode so it does not clash with the duplicateNode harness) that it calls to build the row.
 * Local array: name[32] ("%u" of instNum, at most 10 characters, snprintf, bounded).
 * Scaffolding: RBUSLOG_* as no-ops, DEBUG_ELEMENTS 0, LOCK / UNLOCK on a static recursive mutex as in rbus_element.c, elementNode = the real layout in common.h. getEmptyElementNode
 * (and rt_calloc) are the real ones from librbus. assert() is the real one (an abort when there is no row template).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "common.h"

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)
#define DEBUG_ELEMENTS 0
#define ERROR_CHECK(CMD) \
{ \
  int err; \
  if((err=CMD) != 0) \
  { \
    RBUSLOG_ERROR("Error %d:%s running command " #CMD, err, strerror(err)); \
  } \
}
#define LOCK() ERROR_CHECK(pthread_mutex_lock(&element_mutex))
#define UNLOCK() ERROR_CHECK(pthread_mutex_unlock(&element_mutex))
static pthread_mutex_t element_mutex = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;

#define duplicateNode it_duplicateNode

/* --- copied verbatim --- */
static elementNode* duplicateNode(elementNode* sourceNode, elementNode* parentNode, char const* name )
{
    elementNode* node;
    elementNode* child;
    char fullName[RBUS_MAX_NAME_LENGTH];
    node = getEmptyElementNode();

    snprintf(fullName, RBUS_MAX_NAME_LENGTH, "%s.%s", parentNode->fullName, name);
    node->fullName = strdup(fullName);
    node->name = strdup(name);
    node->type = sourceNode->type;
    node->cbTable = sourceNode->cbTable;
    node->parent = parentNode;

    /*add new node to the parent's child list*/
    if(parentNode->child)
    {
        child = parentNode->child;
        while(child->nextSibling)
            child = child->nextSibling;
        child->nextSibling = node;
    }
    else
    {
        parentNode->child = node;
    }

    /*duplicate children of sourceNode*/
    child = sourceNode->child;
    while(child)
    {
        duplicateNode(child, node, child->name);
        child = child->nextSibling;
    }

    return node;
}

extern "C" elementNode* instantiateTableRow(elementNode* tableNode, uint32_t instNum, char const* alias)
{
    elementNode* rowTemplate;
    char name[32];
    if(!tableNode)
        return NULL;

    LOCK();
#if DEBUG_ELEMENTS
    RBUSLOG_INFO("table=%s instNum=%u alias=%s", tableNode->fullName, instNum, alias);
    printElement(tableNode, 0);
#endif

#if DEBUG_ELEMENTS
    {
        elementNode* root = tableNode;
        while(root->parent)
            root = root->parent;
        RBUSLOG_INFO("################### BEFORE INSTANTION ###################");
        printRegisteredElements(root, 0);
        RBUSLOG_INFO("#########################################################");
    }
#endif

    /*find the row template which has name="{i}"*/

    rowTemplate = tableNode->child;
    while(rowTemplate)
    {
        /* start fix 1 */
        if(rowTemplate->name && strcmp(rowTemplate->name, "{i}") == 0)
        /* end fix 1 */
            break;
        rowTemplate = rowTemplate->nextSibling;
    }

    if(!rowTemplate)
    {
	UNLOCK();
        /* start fix 2 */
        /* a table without a row template is an error return (NULL), not an abort */
        /* end fix 2 */
        RBUSLOG_ERROR("ERROR: row template not found for table %s", tableNode->fullName);
        return NULL;
    }

    snprintf(name, 32, "%u", instNum);

    elementNode* row = duplicateNode(rowTemplate, tableNode, name);

    if(alias)
    {
        row->alias = strdup(alias);
    }

#if DEBUG_ELEMENTS
    {
        elementNode* root = tableNode;
        while(root->parent)
            root = root->parent;
        RBUSLOG_INFO("################### AFTER INSTANTION ####################");
        printRegisteredElements(root, 0);
        RBUSLOG_INFO("#########################################################");
    }
#endif
    UNLOCK();

    return row;
}
