/*
 * HANDLER: duplicateNode (ORIGINAL, crash reproducer: no fix applied)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rbus/rbus_element.c:912 (static there, made extern "C" here).
 * Local array: fullName[RBUS_MAX_NAME_LENGTH = 256] ("<parent fullName>.<name>", snprintf, bounded).
 * Scaffolding: elementNode = the real layout in common.h. getEmptyElementNode (and rt_calloc) are the real ones from librbus. Nothing else is needed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* --- copied verbatim --- */
extern "C" elementNode* duplicateNode(elementNode* sourceNode, elementNode* parentNode, char const* name )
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
