CXX = g++
RBUS = $(HOME)/Desktop/RBUS_Workspace/rbus
LIBS = $(RBUS)/build/rbus/src
SRC = main.cpp set_filter_value.cpp construct_set_filter_value.cpp set_filter_value_test.cpp completion.cpp construct_completion.cpp completion_test.cpp hints.cpp construct_hints.cpp hints_test.cpp rbusValue_ToString.cpp construct_rbusValue_ToString.cpp rbusValue_ToString_test.cpp rbus_log_handler.cpp construct_rbus_log_handler.cpp rbus_log_handler_test.cpp execute_discover_component_cmd.cpp construct_execute_discover_component_cmd.cpp execute_discover_component_cmd_test.cpp validate_and_execute_open_n_close_direct_cmd.cpp construct_validate_and_execute_open_n_close_direct_cmd.cpp validate_and_execute_open_n_close_direct_cmd_test.cpp validate_and_execute_get_cmd.cpp construct_validate_and_execute_get_cmd.cpp validate_and_execute_get_cmd_test.cpp rbusOpenDirect_SubAdd.cpp construct_rbusOpenDirect_SubAdd.cpp rbusOpenDirect_SubAdd_test.cpp rbusCloseDirect_SubRemove.cpp construct_rbusCloseDirect_SubRemove.cpp rbusCloseDirect_SubRemove_test.cpp unregisterTableRow.cpp construct_unregisterTableRow.cpp unregisterTableRow_test.cpp get_recursive_partialpath_handler.cpp construct_get_recursive_partialpath_handler.cpp get_recursive_partialpath_handler_test.cpp get_recursive_wildcard_handler_internal.cpp construct_get_recursive_wildcard_handler_internal.cpp get_recursive_wildcard_handler_internal_test.cpp get_parameter_names_recurse.cpp construct_get_parameter_names_recurse.cpp get_parameter_names_recurse_test.cpp subscribe_callback_handler.cpp construct_subscribe_callback_handler.cpp subscribe_callback_handler_test.cpp create_direct_connection_callback_handler.cpp construct_create_direct_connection_callback_handler.cpp create_direct_connection_callback_handler_test.cpp rbus_open.cpp construct_rbus_open.cpp rbus_open_test.cpp rbus_close.cpp construct_rbus_close.cpp rbus_close_test.cpp rbusTable_registerRow.cpp construct_rbusTable_registerRow.cpp rbusTable_registerRow_test.cpp rbusTable_getRowNames.cpp construct_rbusTable_getRowNames.cpp rbusTable_getRowNames_test.cpp rbus_event_unsubscribe.cpp construct_rbus_event_unsubscribe.cpp rbus_event_unsubscribe_test.cpp subscribe_rawdata_handler.cpp construct_subscribe_rawdata_handler.cpp subscribe_rawdata_handler_test.cpp rbusEvent_SubscribeRawData.cpp construct_rbusEvent_SubscribeRawData.cpp rbusEvent_SubscribeRawData_test.cpp rbusEvent_SubscribeExRawData.cpp construct_rbusEvent_SubscribeExRawData.cpp rbusEvent_SubscribeExRawData_test.cpp rbusEvent_UnsubscribeEx.cpp construct_rbusEvent_UnsubscribeEx.cpp rbusEvent_UnsubscribeEx_test.cpp rbusEvent_PublishRawData.cpp construct_rbusEvent_PublishRawData.cpp rbusEvent_PublishRawData_test.cpp insertElement.cpp construct_insertElement.cpp insertElement_test.cpp duplicateNode.cpp construct_duplicateNode.cpp duplicateNode_test.cpp instantiateTableRow.cpp construct_instantiateTableRow.cpp instantiateTableRow_test.cpp rbusHandle_FetchTimeoutFromFile.cpp construct_rbusHandle_FetchTimeoutFromFile.cpp rbusHandle_FetchTimeoutFromFile_test.cpp rbusHandle_FetchGetTimeout.cpp construct_rbusHandle_FetchGetTimeout.cpp rbusHandle_FetchGetTimeout_test.cpp rbusHandle_FetchSetTimeout.cpp construct_rbusHandle_FetchSetTimeout.cpp rbusHandle_FetchSetTimeout_test.cpp rbusHandle_FetchGetMultiTimeout.cpp construct_rbusHandle_FetchGetMultiTimeout.cpp rbusHandle_FetchGetMultiTimeout_test.cpp rbusHandle_FetchSetMultiTimeout.cpp construct_rbusHandle_FetchSetMultiTimeout.cpp rbusHandle_FetchSetMultiTimeout_test.cpp rbusSubscriptions_loadCache.cpp construct_rbusSubscriptions_loadCache.cpp rbusSubscriptions_loadCache_test.cpp rbusSubscriptions_saveCache.cpp construct_rbusSubscriptions_saveCache.cpp rbusSubscriptions_saveCache_test.cpp rbusValue_ToDebugString.cpp construct_rbusValue_ToDebugString.cpp rbusValue_ToDebugString_test.cpp rbusAsyncSubscribeRetrier_DetermineNextSendTime.cpp construct_rbusAsyncSubscribeRetrier_DetermineNextSendTime.cpp rbusAsyncSubscribeRetrier_DetermineNextSendTime_test.cpp AsyncSubscribeRetrier_threadFunc.cpp construct_AsyncSubscribeRetrier_threadFunc.cpp AsyncSubscribeRetrier_threadFunc_test.cpp rbusAsyncSubscribe_AddSubscription.cpp construct_rbusAsyncSubscribe_AddSubscription.cpp rbusAsyncSubscribe_AddSubscription_test.cpp CreateSpake2PlusInstance.cpp construct_CreateSpake2PlusInstance.cpp CreateSpake2PlusInstance_test.cpp rtConnection_SendInternal.cpp construct_rtConnection_SendInternal.cpp rtConnection_SendInternal_test.cpp rtConnection_ReadAndDropBytes.cpp construct_rtConnection_ReadAndDropBytes.cpp rtConnection_ReadAndDropBytes_test.cpp rtLogPrintf.cpp construct_rtLogPrintf.cpp rtLogPrintf_test.cpp rtMessage_SetUInt64.cpp construct_rtMessage_SetUInt64.cpp rtMessage_SetUInt64_test.cpp rtSocketStorage_FromString.cpp construct_rtSocketStorage_FromString.cpp rtSocketStorage_FromString_test.cpp rtRouteDirect_SendMessage.cpp construct_rtRouteDirect_SendMessage.cpp rtRouteDirect_SendMessage_test.cpp rtRouted_ShouldLimitLog.cpp construct_rtRouted_ShouldLimitLog.cpp rtRouted_ShouldLimitLog_test.cpp rtRouted_ForwardMessage.cpp construct_rtRouted_ForwardMessage.cpp rtRouted_ForwardMessage_test.cpp
OBJ = $(SRC:.cpp=.o)
CXXFLAGS = -fsanitize=address -g -O0 -fpermissive -I$(RBUS)/include -I$(RBUS)/src/rtmessage -I$(RBUS)/src/core
LDFLAGS = -fsanitize=address -L$(LIBS)/rbus -L$(LIBS)/core -L$(LIBS)/rtmessage -lrbus -lrbuscore -lrtMessage -lcjson -Wl,-rpath,$(LIBS)/rbus:$(LIBS)/core:$(LIBS)/rtmessage

all: main
	ASAN_OPTIONS=detect_leaks=0 ./main

main: $(OBJ)
	$(CXX) -o $@ $(OBJ) $(LDFLAGS)

%.o: %.cpp common.h
	$(CXX) $(CXXFLAGS) -c $< -o $@

# PR regression gtests on the real rbus tree (ASan build, own rtrouted): see gtest/run_gtest.sh
gtest567:
	./gtest/run_gtest.sh reopen

gtest567_nofix:
	NOFIX=1 ./gtest/run_gtest.sh reopen

gtest568:
	./gtest/run_gtest.sh wildcard

gtest568_nofix:
	NOFIX=1 ./gtest/run_gtest.sh wildcard

gtest569:
	./gtest/run_gtest.sh rownames

gtest569_nofix:
	NOFIX=1 ./gtest/run_gtest.sh rownames

gtest571:
	PATCH=$(HOME)/Desktop/PR571_update.patch ./gtest/run_gtest.sh base64

gtest571_nofix:
	./gtest/run_gtest.sh base64

.PHONY: gtest571 gtest571_nofix gtest569 gtest569_nofix gtest567 gtest567_nofix gtest568 gtest568_nofix

clean:
	rm -f $(OBJ) main
