#include <stdio.h>
#include "common.h"

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);

	// src: set_filter_value (rbus utils/rbuscli/rbuscli.c)
//	run_all_tests_set_filter_value();

	// src: completion (rbus utils/rbuscli/rbuscli.c)
//	run_all_tests_completion();

	// src: hints (rbus utils/rbuscli/rbuscli.c)
//	run_all_tests_hints();

	// src: rbusValue_ToString (rbus src/rbus/rbus_value.c)
//	run_all_tests_rvts();

	// src: rbus_log_handler (rbus utils/rbuscli/rbuscli.c)
//	run_all_tests_rbus_log_handler();

	// src: execute_discover_component_cmd (rbus utils/rbuscli/rbuscli.c)
//	run_all_tests_execute_discover_component_cmd();

	// src: validate_and_execute_open_n_close_direct_cmd (rbus utils/rbuscli/rbuscli.c)
//	run_all_tests_validate_and_execute_open_n_close_direct_cmd();

	// src: validate_and_execute_get_cmd (rbus utils/rbuscli/rbuscli.c)
//	run_all_tests_validate_and_execute_get_cmd();

	// src: rbusOpenDirect_SubAdd (rbus src/rbus/rbus.c)
//	run_all_tests_rbusOpenDirect_SubAdd();

	// src: rbusCloseDirect_SubRemove (rbus src/rbus/rbus.c)
//	run_all_tests_rbusCloseDirect_SubRemove();

	// src: unregisterTableRow (rbus src/rbus/rbus.c)
//	run_all_tests_unregisterTableRow();

	// src: _get_recursive_partialpath_handler (rbus src/rbus/rbus.c)
//	run_all_tests_get_recursive_partialpath_handler();

	// src: _get_recursive_wildcard_handler_internal (rbus src/rbus/rbus.c)
//	run_all_tests_get_recursive_wildcard_handler_internal();

	// src: _get_parameter_names_recurse (rbus src/rbus/rbus.c)
//	run_all_tests_get_parameter_names_recurse();

	// src: _subscribe_callback_handler (rbus src/rbus/rbus.c)
//	run_all_tests_subscribe_callback_handler();

	// src: _create_direct_connection_callback_handler (rbus src/rbus/rbus.c)
//	run_all_tests_create_direct_connection_callback_handler();

	// src: rbus_open (rbus src/rbus/rbus.c)
//	run_all_tests_rbus_open();

	// src: rbus_close (rbus src/rbus/rbus.c)
//	run_all_tests_rbus_close();

	// src: rbusTable_registerRow (rbus src/rbus/rbus.c)
//	run_all_tests_rbusTable_registerRow();

	// src: rbusTable_getRowNames (rbus src/rbus/rbus.c)
//	run_all_tests_rbusTable_getRowNames();

	// src: _rbus_event_unsubscribe (rbus src/rbus/rbus.c)
//	run_all_tests_rbus_event_unsubscribe();

	// src: _subscribe_rawdata_handler (rbus src/rbus/rbus.c)
//	run_all_tests_subscribe_rawdata_handler();

	// src: rbusEvent_SubscribeRawData (rbus src/rbus/rbus.c)
//	run_all_tests_rbusEvent_SubscribeRawData();

	// src: rbusEvent_SubscribeExRawData (rbus src/rbus/rbus.c)
//	run_all_tests_rbusEvent_SubscribeExRawData();

	// src: rbusEvent_UnsubscribeEx (rbus src/rbus/rbus.c)
//	run_all_tests_rbusEvent_UnsubscribeEx();

	// src: rbusEvent_PublishRawData (rbus src/rbus/rbus.c)
//	run_all_tests_rbusEvent_PublishRawData();

	// src: insertElement (rbus src/rbus/rbus_element.c)
//	run_all_tests_insertElement();

	// src: duplicateNode (rbus src/rbus/rbus_element.c)
//	run_all_tests_duplicateNode();

	// src: instantiateTableRow (rbus src/rbus/rbus_element.c)
//	run_all_tests_instantiateTableRow();

	// src: rbusHandle_FetchTimeoutFromFile (rbus src/rbus/rbus_handle.c)
//	run_all_tests_rbusHandle_FetchTimeoutFromFile();

	// src: rbusHandle_FetchGetTimeout (rbus src/rbus/rbus_handle.c)
//	run_all_tests_rbusHandle_FetchGetTimeout();

	// src: rbusHandle_FetchSetTimeout (rbus src/rbus/rbus_handle.c)
//	run_all_tests_rbusHandle_FetchSetTimeout();

	// src: rbusHandle_FetchGetMultiTimeout (rbus src/rbus/rbus_handle.c)
//	run_all_tests_rbusHandle_FetchGetMultiTimeout();

	// src: rbusHandle_FetchSetMultiTimeout (rbus src/rbus/rbus_handle.c)
//	run_all_tests_rbusHandle_FetchSetMultiTimeout();

	// src: rbusSubscriptions_loadCache (rbus src/rbus/rbus_subscriptions.c)
//	run_all_tests_rbusSubscriptions_loadCache();

	// src: rbusSubscriptions_saveCache (rbus src/rbus/rbus_subscriptions.c)
//	run_all_tests_rbusSubscriptions_saveCache();

	// src: rbusValue_ToDebugString (rbus src/rbus/rbus_value.c)
//	run_all_tests_rbusValue_ToDebugString();

	// src: rbusAsyncSubscribeRetrier_DetermineNextSendTime (rbus src/rbus/rbus_asyncsubscribe.c)
//	run_all_tests_rbusAsyncSubscribeRetrier_DetermineNextSendTime();

	// src: AsyncSubscribeRetrier_threadFunc (rbus src/rbus/rbus_asyncsubscribe.c)
//	run_all_tests_AsyncSubscribeRetrier_threadFunc();

	// src: rbusAsyncSubscribe_AddSubscription (rbus src/rbus/rbus_asyncsubscribe.c)
//	run_all_tests_rbusAsyncSubscribe_AddSubscription();

	// src: CreateSpake2PlusInstance (rbus src/rtmessage/rtCipher.c)
//	run_all_tests_CreateSpake2PlusInstance();

	// src: rtConnection_SendInternal (rbus src/rtmessage/rtConnection.c)
//	run_all_tests_rtConnection_SendInternal();

	// src: _rtConnection_ReadAndDropBytes (rbus src/rtmessage/rtConnection.c)
//	run_all_tests_rtConnection_ReadAndDropBytes();

	// src: rtLogPrintf (rbus src/rtmessage/rtLog.c)
//	run_all_tests_rtLogPrintf();

	// src: rtMessage_SetUInt64 (rbus src/rtmessage/rtMessage.c)
//	run_all_tests_rtMessage_SetUInt64();

	// src: rtSocketStorage_FromString (rbus src/rtmessage/rtSocket.c)
//	run_all_tests_rtSocketStorage_FromString();

	// src: rtRouteDirect_SendMessage (rbus src/rtmessage/rtrouteBase.c)
//	run_all_tests_rtRouteDirect_SendMessage();

	// src: rtRouted_ShouldLimitLog (rbus src/rtmessage/rtrouted.c)
//	run_all_tests_rtRouted_ShouldLimitLog();

	// src: rtRouted_ForwardMessage (rbus src/rtmessage/rtrouted.c)
//	run_all_tests_rtRouted_ForwardMessage();

	// src: rtRouted_RegisterNewClient (rbus src/rtmessage/rtrouted.c)
//	run_all_tests_rtRouted_RegisterNewClient();

	// src: main (rbus src/rtmessage/rtrouted.c, option parsing)
//	run_all_tests_main_rtrouted();

	// src: rtConnection_ConnectAndRegister (rbus src/rtmessage/rtConnection.c)
//	run_all_tests_rtConnection_ConnectAndRegister();

	// src: check_router (rbus src/rtmessage/rtConnection.c, WITH_SPAKE2 only)
//	run_all_tests_check_router();

	// src: logTreeTopic (rbus src/rtmessage/rtRoutingTree.c)
//	run_all_tests_logTreeTopic();

	// src: rtRouted_TransactionTimingDetails (rbus src/rtmessage/rtrouted.c, MSG_ROUNDTRIP_TIME)
//	run_all_tests_rtRouted_TransactionTimingDetails();

	// src: rtRouted_SendMessage (rbus src/rtmessage/rtrouted.c)
//	run_all_tests_rtRouted_SendMessage();

	// src: main (rbus src/rtmessage/rtsub.c, command line)
	run_all_tests_main_rtsub();

	return 0;
}
