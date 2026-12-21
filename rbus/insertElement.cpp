/*
 * HANDLER: insertElement (fix 1 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus_element.c:224 (made extern "C"). Local array: buff[RBUS_MAX_NAME_LENGTH = 256] (full names of the created nodes, snprintf, bounded).
 * Scaffolding: RBUSLOG_* as no-ops, ERROR_CHECK / LOCK / UNLOCK and the mutex globals as in rbus_element.c (static here), elementNode = the real layout in common.h, and the forward
 * declaration of the static replicateAcrossTableRowInstances renamed (#define) to a stand-in that records the call. getEmptyElementNode (and rt_calloc) are the real ones from librbus.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)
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

static pthread_mutex_t element_mutex;
static int mutex_init = 0;
std::vector<std::string> rie_calls;

#define replicateAcrossTableRowInstances harness_replicate
static void harness_replicate(elementNode* newNode);

/* --- copied verbatim --- */
extern "C" elementNode* insertElement(elementNode* root, rbusDataElement_t* elem)
{
    char* token = NULL;
    char* name = NULL;
    char* saveptr = NULL;
    elementNode* currentNode = root;
    elementNode* tempNode = NULL;
    elementNode* nextNode = NULL;
    int ret = 0, createChild = 0;
    char buff[RBUS_MAX_NAME_LENGTH];
    pthread_mutexattr_t attrib;

    if(!mutex_init)
    {
       ERROR_CHECK(pthread_mutexattr_init(&attrib));
       ERROR_CHECK(pthread_mutexattr_settype(&attrib, PTHREAD_MUTEX_RECURSIVE));
       ERROR_CHECK(pthread_mutex_init(&element_mutex, &attrib));
       mutex_init = 1;
    }

    /* start fix 1 */
    if(currentNode == NULL || elem == NULL || elem->name == NULL)
    /* end fix 1 */
    {
        return NULL;
    }
    LOCK();
    nextNode = currentNode->child;
    createChild = 1;

    RBUSLOG_DEBUG("Request to insert element [%s]!!", elem->name);

    name = strdup(elem->name);

    /* If this is a table being registered using .{i}. syntax, such as
       "Device.WiFi.AccessPoint.{i}.", then we strip off the .{i}.
       because its the token before that which is the actual table name.
        e.g. "Device.WiFi.AccessPoint." is the table and {i} is a row placeholder.
       After the table is added below, we will add the {i} as child of table, 
        but this {i} will be called a row template.  And from this template
        we can instantiate all the objects and properties under it when we 
        add a row instance.
     */
    if(elem->type == RBUS_ELEMENT_TYPE_TABLE)
    {
        size_t len = strlen(name);
        if(len > 4)
        {
            if(strcmp(name + len - 5, ".{i}.") == 0)
            {
                name[len-5] = 0;
            }
            else if(strcmp(name + len - 4, ".{i}") == 0)
            {
                name[len-4] = 0;
            }
        }
    }

    token = strtok_r(name, ".", &saveptr);

    while( token != NULL )
    {
        if(nextNode == NULL)
        {
            if(createChild)
            {
                RBUSLOG_DEBUG("Create child [%s]", token);
                tempNode = getEmptyElementNode();
                tempNode->parent = currentNode;
                if(currentNode == root)    
                {
                    tempNode->fullName = strdup(token);
                }
                else
                {
                    snprintf(buff, RBUS_MAX_NAME_LENGTH, "%s.%s", currentNode->fullName, token);
                    tempNode->fullName = strdup(buff);
                }
                tempNode->name = strdup(token);
                currentNode->child = tempNode;
                currentNode = tempNode;
                nextNode = currentNode->child;
                createChild = 1;
            }
        }
        while(nextNode != NULL)
        {
            RBUSLOG_DEBUG("child name=[%s], Token = [%s]", nextNode->name, token);
            if(strcmp(nextNode->name, token) == 0)
            {
                currentNode = nextNode;
                nextNode = currentNode->child;
                createChild = 1;
                break;
            }
            else
            {
                currentNode = nextNode;
                nextNode = currentNode->nextSibling;
                createChild = 0;
                if(nextNode == NULL)
                {
                    RBUSLOG_DEBUG("Create Sibling [%s]", token);
                    tempNode = getEmptyElementNode();
                    tempNode->parent = currentNode->parent;
                    if(currentNode->parent->fullName)
                        snprintf(buff, RBUS_MAX_NAME_LENGTH, "%s.%s", currentNode->parent->fullName, token);
                    else
                        snprintf(buff, RBUS_MAX_NAME_LENGTH, "%s", token);
                    RBUSLOG_DEBUG("Full name [%s]", buff);
                    tempNode->fullName = strdup(buff);
                    tempNode->name = strdup(token);
                    currentNode->nextSibling = tempNode;
                    currentNode = tempNode;
                    createChild = 1;
                }
            }
        }
        token = strtok_r(NULL, ".", &saveptr);
    }
    if(ret == 0)
    {
        currentNode->type = elem->type;
        currentNode->cbTable.getHandler = elem->cbTable.getHandler;
        currentNode->cbTable.setHandler = elem->cbTable.setHandler;
        currentNode->cbTable.tableAddRowHandler = elem->cbTable.tableAddRowHandler;
        currentNode->cbTable.tableRemoveRowHandler = elem->cbTable.tableRemoveRowHandler;
        currentNode->cbTable.eventSubHandler = elem->cbTable.eventSubHandler;

        /* See the big comment near the top of this function.
           We add {i} as a child object of the table.
           This will be the row template used to instantiate rows from.
           Its presumed a provider will register more elements under this, such as
            Device.WiFi.AccessPoint.{i}.Foo etc,...
         */
        if(elem->type == RBUS_ELEMENT_TYPE_TABLE)
        {
            elementNode* rowTemplate = getEmptyElementNode();
            rowTemplate->parent = currentNode;
            rowTemplate->name = strdup("{i}");
            snprintf(buff, RBUS_MAX_NAME_LENGTH, "%s.%s", currentNode->fullName, rowTemplate->name);
            rowTemplate->fullName = strdup(buff);
            currentNode->child = rowTemplate;
            currentNode->cbTable.tableSyncHandler = elem->cbTable.methodHandler;
        }
        else
        {
            currentNode->cbTable.methodHandler = elem->cbTable.methodHandler;
        }
    }
    free(name);
    UNLOCK();

    replicateAcrossTableRowInstances(currentNode);

    return currentNode;
}

static void harness_replicate(elementNode* newNode) { rie_calls.push_back(std::string("replicate:") + (newNode && newNode->fullName ? newNode->fullName : "(null)")); }
