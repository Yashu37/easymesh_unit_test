/*
 * TEST CASES / CONSTRUCTOR: construct_subscribe_callback_handler
 *
 * _subscribe_callback_handler(handle, request, response, method): the request message carries event name, sender, hasPayload [payload message: componentId, interval,
 * duration, hasFilter [filter]], publishOnSubscribe, rawData. The element is looked up (missing -> ELEMENT_DOES_NOT_EXIST; a table whose name does not end with '.' ->
 * INVALID_EVENT), subscribeHandlerImpl is called (subscribe for METHOD_SUBSCRIBE, unsubscribe otherwise) and the response gets: the result, then - when publishOnSubscribe
 * and the subscription succeeded - the initial value (wildcard: numberOfEntries; table: numberOfEntries plus one "path<N>" = "<event><N>." property per row, names cut to 255
 * characters; other element: the getHandler value, or 0 when there is no getHandler) as 1 + an INITIAL_VALUE event, and finally the subscription id.
 * Element tree: Device { Prop (getHandler), NoGet (no getHandler), Obj (object), Tbl (table) }, and "Device.Tbl.*.P" (wildcard path to a getHandler property).
 * Inputs crossed: subscribe / unsubscribe, payload none / present / flag without message, filter, publish on / off, raw data, impl result, element kinds, 0 / 1 / 3 table rows,
 * wildcard counts, getHandler value / no value / failure, event names of 240 .. 1000 characters, empty / truncated request, NULL handle / request / response / method.
 * Expected (CORRECT behaviour): the response bytes and the recorded stand-in calls of the reference in the runner; a NULL handle / request / method is answered with
 * RBUSCORE_ERROR_INVALID_PARAM and a NULL response pointer is not touched.
 * No array overflow / underflow: fullName[256] / row_instance[256] are written by snprintf only. Rows named reject_* aborted the original (NULL arguments); they pass with
 * fixes 1-2.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

/* {name, event, epad, method, has_payload, hasFilter, publish, raw, comp, interval, duration, impl_rc, subid, rows, wc_count, gh, bad, nulls} */
ssc_case_t ssc_suite[] = {
 {"ok_subscribe_property",             "Device.Prop", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 11, 0, 0, 0, 0, 0},
 {"ok_unsubscribe_property",           "Device.Prop", 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 0, 0},
 {"ok_payload_values",                 "Device.Prop", 0, 0, 1, 0, 0, 0, 7, 100, 200, 0, 13, 0, 0, 0, 0, 0},
 {"ok_payload_with_filter",            "Device.Prop", 0, 0, 1, 1, 0, 0, 7, 100, 200, 0, 14, 0, 0, 0, 0, 0},
 {"ok_payload_flag_without_message",   "Device.Prop", 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 15, 0, 0, 0, 0, 0},
 {"ok_raw_data_flag",                  "Device.Prop", 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0},
 {"ok_publish_value",                  "Device.Prop", 0, 0, 1, 0, 1, 0, 3, 5, 6, 0, 17, 0, 0, 0, 0, 0},
 {"ok_publish_value_with_filter",      "Device.Prop", 0, 0, 1, 1, 1, 0, 3, 5, 6, 0, 18, 0, 0, 0, 0, 0},
 {"ok_publish_no_payload",             "Device.Prop", 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 19, 0, 0, 0, 0, 0},
 {"ok_publish_get_handler_no_value",   "Device.Prop", 0, 0, 1, 0, 1, 0, 3, 5, 6, 0, 20, 0, 0, 1, 0, 0},
 {"ok_publish_get_handler_fails",      "Device.Prop", 0, 0, 1, 0, 1, 0, 3, 5, 6, 0, 21, 0, 0, 2, 0, 0},
 {"ok_publish_no_get_handler",         "Device.NoGet", 0, 0, 1, 0, 1, 0, 3, 5, 6, 0, 22, 0, 0, 0, 0, 0},
 {"ok_publish_object_no_get_handler",  "Device.Obj", 0, 0, 1, 0, 1, 0, 3, 5, 6, 0, 23, 0, 0, 0, 0, 0},
 {"ok_publish_impl_fails_no_initial",  "Device.Prop", 0, 0, 1, 0, 1, 0, 3, 5, 6, 7, 24, 0, 0, 0, 0, 0},
 {"ok_missing_element",                "Device.Missing", 0, 0, 1, 0, 1, 0, 3, 5, 6, 0, 25, 0, 0, 0, 0, 0},
 {"ok_table_without_dot_invalid",      "Device.Tbl", 0, 0, 1, 0, 1, 0, 3, 5, 6, 0, 26, 2, 0, 0, 0, 0},
 {"ok_table_with_dot_no_publish",      "Device.Tbl.", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 27, 2, 0, 0, 0, 0},
 {"ok_table_publish_0_rows",           "Device.Tbl.", 0, 0, 1, 0, 1, 0, 3, 5, 6, 0, 28, 0, 0, 0, 0, 0},
 {"ok_table_publish_1_row",            "Device.Tbl.", 0, 0, 1, 0, 1, 0, 3, 5, 6, 0, 29, 1, 0, 0, 0, 0},
 {"ok_table_publish_3_rows",           "Device.Tbl.", 0, 0, 1, 1, 1, 0, 3, 5, 6, 0, 30, 3, 0, 0, 0, 0},
 {"ok_table_publish_impl_fails",       "Device.Tbl.", 0, 0, 1, 0, 1, 0, 3, 5, 6, 9, 31, 3, 0, 0, 0, 0},
 {"ok_wildcard_publish_0",             "Device.Tbl.*.P", 0, 0, 1, 0, 1, 0, 3, 5, 6, 0, 32, 0, 0, 0, 0, 0},
 {"ok_wildcard_publish_4",             "Device.Tbl.*.P", 0, 0, 1, 1, 1, 1, 3, 5, 6, 0, 33, 0, 4, 0, 0, 0},
 {"ok_wildcard_no_publish",            "Device.Tbl.*.P", 0, 0, 1, 0, 0, 0, 3, 5, 6, 0, 34, 0, 4, 0, 0, 0},
 {"ok_table_name_240_rows",            "Device.Tbl", 233, 0, 1, 0, 1, 0, 3, 5, 6, 0, 35, 2, 0, 0, 0, 0},
 {"ok_table_name_250_rows_cut",        "Device.Tbl", 243, 0, 1, 0, 1, 0, 3, 5, 6, 0, 36, 2, 0, 0, 0, 0},
 {"ok_table_name_300_rows_cut",        "Device.Tbl", 293, 0, 1, 0, 1, 0, 3, 5, 6, 0, 37, 2, 0, 0, 0, 0},
 {"ok_table_name_1000_rows_cut",       "Device.Tbl", 993, 0, 1, 0, 1, 0, 3, 5, 6, 0, 38, 3, 0, 0, 0, 0},
 {"ok_unsubscribe_table_publish_flag", "Device.Tbl.", 0, 1, 1, 0, 1, 0, 3, 5, 6, 0, 39, 1, 0, 0, 0, 0},
 {"ok_empty_request",                  "Device.Prop", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 40, 0, 0, 0, 1, 0},
 {"ok_event_only_request",             "Device.Prop", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 41, 0, 0, 0, 2, 0},
 /* ---- aborted the original, fixed ---- */
 {"reject_null_handle",                 "Device.Prop", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 42, 0, 0, 0, 0, 1},
 {"reject_null_request",                "Device.Prop", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 43, 0, 0, 0, 0, 2},
 {"reject_null_response",               "Device.Prop", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 44, 0, 0, 0, 0, 3},
 {"reject_null_method",                 "Device.Prop", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 45, 0, 0, 0, 0, 4},
 {NULL, "", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
};
