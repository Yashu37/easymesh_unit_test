#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include "common.h"
#include <sanitizer/asan_interface.h>

void run_all_tests_device_tget_inner(void);   /* declared here, not in common.h: keeps make incremental */
void run_all_tests_wf6ap_get_inner(void);
void run_all_tests_cmd_channelscan(void);
void run_all_tests_cmd_clientassocctrlrequest(void);
void run_all_tests_cmd_clientsteer(void);
void run_all_tests_cmd_steerwifibh(void);
void run_all_tests_cmd_unassocstalinkmetricsquery(void);
void run_all_tests_cmd_disassociate(void);
void run_all_tests_curops_get_inner(void);
void run_all_tests_device_get_inner(void);
void run_all_tests_radio_tget_params(void);
void run_all_tests_wf6ap_tget_params(void);
void run_all_tests_handle_failed_conn_msg(void);
void run_all_tests_analyze_unassoc_sta_metrics_query(void);
void run_all_tests_bss_tget_params(void);
void run_all_tests_sta_tget_params(void);
void run_all_tests_bstamld_get_inner(void);
void run_all_tests_radio_get_inner(void);
void run_all_tests_analyze_remove_device(void);
void run_all_tests_get_sta_vht_caps_str(void);
void run_all_tests_dev_test_decode(void);
void run_all_tests_get_sta_ht_caps_str(void);
void run_all_tests_ssid_tget_inner(void);
void run_all_tests_stamld_tget_params(void);
void run_all_tests_apmld_tget_params(void);
void run_all_tests_rcaps_get_inner(void);
void run_all_tests_sta_get_inner(void);
void run_all_tests_bss_get_inner(void);
void run_all_tests_affsta_get_inner(void);
void run_all_tests_create_node(void);
void run_all_tests_string_to_macbytes(void);
void run_all_tests_create_cac_cap_tlv(void);
void run_all_tests_nodes_listener(void);
void run_all_tests_set_bp_filter(void);
void run_all_tests_create_data_model(void);
void run_all_tests_dm_bss_encode(void);
void run_all_tests_policy_sync_db(void);
void run_all_tests_sta_compare_db(void);
void run_all_tests_policy_update_db(void);
void run_all_tests_network_sync_db(void);
void run_all_tests_network_ssid_sync_db(void);
void run_all_tests_network_init(void);
void run_all_tests_opclass_sync_db(void);
void run_all_tests_opclass_update_db(void);
void run_all_tests_sta_sync_db(void);
void run_all_tests_bss_sync_db(void);
void run_all_tests_config_reset(void);
void run_all_tests_print_config(void);
void run_all_tests_radio_cap_update_db(void);
void run_all_tests_hash_hex(void);
void run_all_tests_wps_kdf(void);
void run_all_tests_kdf_len(void);
void run_all_tests_key_unwrap(void);
void run_all_tests_ec_b64key(void);
void run_all_tests_validation_main(void);
void run_all_tests_tr181_main(void);
extern "C" void run_all_tests_memwraptool_event_webconfig_set_data(void);
extern "C" void run_all_tests_memwraptool_monitor_done_event(void);
extern "C" void run_all_tests_csi_del_session(void);
extern "C" void run_all_tests_csi_get_handler(void);
extern "C" void run_all_tests_csi_get_session(void);
extern "C" void run_all_tests_csi_set_client_mac(void);
extern "C" void run_all_tests_csi_set_handler(void);
extern "C" void run_all_tests_do_pipe_publish(void);
extern "C" void run_all_tests_eventHandler(void);
extern "C" void run_all_tests_motion_init(void);
extern "C" void run_all_tests_pipeSignalHandler(void);
extern "C" void run_all_tests_process_csi_data(void);
extern "C" void run_all_tests_webconfig_hal_csi_apply(void);
extern "C" void run_all_tests_off_chan_scan_init(void);
extern "C" void run_all_tests_assoc_client_response_sm(void);
extern "C" void run_all_tests_client_hal_to_sample(void);
extern "C" void run_all_tests_client_sample_add(void);
int main() {
	/* unbuffered stdout so per-test lines flush before any crash/abort */
	setvbuf(stdout, NULL, _IONBF, 0);
#if 0
	run_all_tests_handle_bsta_cap_report();
	run_all_tests_get_first_tlv();
	run_all_tests_get_next_tlv();
	run_all_tests_handle_ap_metrics_response();
	run_all_tests_handle_channel_scan_rprt();
	run_all_tests_handle_channel_scan_req();
	run_all_tests_handle_unassoc_sta_link_metrics_tlv();
	run_all_tests_handle_ap_operational_bss();
        run_all_tests_handle_beacon_metrics_query();
        run_all_tests_get_supported_service();
	run_all_tests_handle_channel_scan_req();
	run_all_tests_get_radio_id_channel_scan_req();
#endif
	// base64_decode OOB crash check (OneWifi lib/common/util.c).
	// Kept last: it aborts under ASan on invalid-char input.
//	run_all_tests_base64_decode();

	// base64_encode OOB crash check (OneWifi lib/common/util.c).
//	run_all_tests_base64_encode();

	// cmd_log OOB crash check (OneWifi lib/common/os.c).
//	run_all_tests_cmd_log();

	// file_get OOB crash check (OneWifi lib/common/util.c).
//	run_all_tests_file_get();

	// mon_check_process OOB crash check (OneWifi lib/common/monitor.c).
//	run_all_tests_mon_check_process();

	// mon_sig_crash OOB crash check (OneWifi lib/common/monitor.c).
//	run_all_tests_mon_sig_crash();

	// mon_sig_forward OOB crash check (OneWifi lib/common/monitor.c).
//	run_all_tests_mon_sig_forward();

	// mon_sig_str OOB crash check (OneWifi lib/common/monitor.c).
//	run_all_tests_mon_sig_str();

	// os_cmd_exec_xv OOB crash check (OneWifi lib/common/os_exec.c).
//	run_all_tests_os_cmd_exec_xv();

	// os_pid_from_file OOB crash check (OneWifi lib/common/os.c).
//	run_all_tests_os_pid_from_file();

	// os_popen OOB crash check (OneWifi lib/common/os.c).
//	run_all_tests_os_popen();

	// parse_uri OOB crash check (OneWifi lib/common/util.c).
//	run_all_tests_parse_uri();

	// strexread OOB crash check (OneWifi lib/common/util.c).
//	run_all_tests_strexread();

	// unii_5g_chan2list OOB crash check (OneWifi lib/common/util.c).
//	run_all_tests_unii_5g_chan2list();

	// devinfo_get_inet_iface_config OOB check (OneWifi lib/datapipeline/devinfo.c).
//	run_all_tests_devinfo_cfg();

	// dpp_mac_str_tmp OOB crash check (OneWifi lib/datapipeline/dppline.c).
//	run_all_tests_dpp_mac_str_tmp();

	// osp_unit_dhcpc_hostname_get OOB check (OneWifi lib/datapipeline/osp_unit_rdk.c).
//	run_all_tests_osp_hostname();

	// radio_get_name_from_cfg OOB check (OneWifi lib/datapipeline/dpp_types.h).
//	run_all_tests_radio_name();

	// ds_tree_check_r OOB crash check (OneWifi lib/ds/ds_tree.c).
//	run_all_tests_ds_tree_check();

	// ds_tree_graphviz_r OOB crash check (OneWifi lib/ds/ds_tree.c).
//	run_all_tests_ds_tree_gv();

	// ds_tree_node_str OOB crash check (OneWifi lib/ds/ds_tree.c).
//	run_all_tests_ds_node_str();

	// log_dynamic_full_path_get OOB check (OneWifi lib/log/log.c).
//	run_all_tests_log_fullpath();

	// log_dynamic_state_handler OOB check (OneWifi lib/log/log.c).
//	run_all_tests_log_state();

	// log_dynamic_update OOB check (OneWifi lib/log/log.c).
//	run_all_tests_log_update();

	// log_meminfo OOB check (OneWifi lib/log/log.c).
//	run_all_tests_log_meminfo();

	// log_severity_parse_sink OOB check (OneWifi lib/log/log.c).
//	run_all_tests_log_sev();

	// logger_remote_log OOB check (OneWifi lib/log/log_remote.c).
//	run_all_tests_logger_remote();

	// logger_traceback_log OOB check (OneWifi lib/log/log_traceback.c).
//	run_all_tests_logger_tb();

	// mlog OOB check (OneWifi lib/log/log.c).
//	run_all_tests_mlog();

	// os_file_open OOB check (OneWifi lib/osa/os_file_ops.c).
//	run_all_tests_os_file_open();

	// os_name_to_pid OOB check (OneWifi lib/osa/os_proc.c).
//	run_all_tests_os_name_pid();

	// os_nif_gateway_del OOB check (OneWifi lib/osa/os_nif_linux.c).
//	run_all_tests_os_nif_gateway_del();

	// os_nif_gateway_set OOB check (OneWifi lib/osa/os_nif_linux.c).
//	run_all_tests_os_nif_gateway_set();

	// os_nif_list_get OOB check (OneWifi lib/osa/os_nif_linux.c).
//	run_all_tests_os_nif_list_get();

	// os_nif_macaddr_from_str OOB check (OneWifi lib/osa/os_nif_linux.c).
//	run_all_tests_os_nif_macaddr_from_str();

	// os_nif_softwds_create OOB check (OneWifi lib/osa/os_nif_linux.c).
//	run_all_tests_os_nif_softwds_create();

	// os_nif_softwds_destroy OOB check (OneWifi lib/osa/os_nif_linux.c).
//	run_all_tests_os_nif_softwds_destroy();

	// os_pid_to_name OOB check (OneWifi lib/osa/os_proc.c).
//	run_all_tests_os_pid_to_name();

	// _ovsdb_cache_insert_row OOB check (OneWifi lib/ovsdb/ovsdb_cache.c).
//	run_all_tests_ovsdb_cache_insert_row();

	// onewifi_ovsdb_cache_pre_fetch OOB check (OneWifi lib/ovsdb/ovsdb_cache.c).
//	run_all_tests_ovsdb_cache_pre_fetch();

	// onewifi_ovsdb_cache_update_cb OOB check (OneWifi lib/ovsdb/ovsdb_cache.c).
//	run_all_tests_ovsdb_cache_update_cb();

	// onewifi_ovsdb_cache_upsert OOB check (OneWifi lib/ovsdb/ovsdb_cache.c).
//	run_all_tests_ovsdb_cache_upsert();

	// onewifi_ovsdb_method_send_s OOB check (OneWifi lib/ovsdb/ovsdb_sync.c).
//	run_all_tests_ovsdb_method_send_s();

	// onewifi_ovsdb_sync_update_one_get_uuid OOB check (OneWifi lib/ovsdb/ovsdb_sync_api.c).
//	run_all_tests_ovsdb_sync_update_one_get_uuid();

	// onewifi_ovsdb_sync_update_where OOB check (OneWifi lib/ovsdb/ovsdb_sync_api.c).
//	run_all_tests_ovsdb_sync_update_where();

	// onewifi_ovsdb_sync_upsert_where OOB check (OneWifi lib/ovsdb/ovsdb_sync_api.c).
//	run_all_tests_ovsdb_sync_upsert_where();

	// onewifi_ovsdb_table_filter_row OOB check (OneWifi lib/ovsdb/ovsdb_table.c).
//	run_all_tests_ovsdb_table_filter_row();

	// onewifi_ovsdb_table_from_json OOB check (OneWifi lib/ovsdb/ovsdb_table.c).
//	run_all_tests_ovsdb_table_from_json();

	// onewifi_ovsdb_table_monitor_columns OOB check (OneWifi lib/ovsdb/ovsdb_table.c).
//	run_all_tests_ovsdb_table_monitor_columns();

	// onewifi_ovsdb_table_monitor_filter OOB check (OneWifi lib/ovsdb/ovsdb_table.c).
//	run_all_tests_ovsdb_table_monitor_filter();

	// onewifi_ovsdb_table_to_json OOB check (OneWifi lib/ovsdb/ovsdb_table.c).
//	run_all_tests_ovsdb_table_to_json();

	// onewifi_ovsdb_table_update_cb OOB check (OneWifi lib/ovsdb/ovsdb_table.c).
//	run_all_tests_ovsdb_table_update_cb();

	// onewifi_ovsdb_tran_comment OOB check (OneWifi lib/ovsdb/ovsdb_method.c).
//	run_all_tests_ovsdb_tran_comment();

	// onewifi_ovsdb_update_changed OOB check (OneWifi lib/ovsdb/ovsdb_update.c).
//	run_all_tests_ovsdb_update_changed();

	// ovsdb_get_update_result_count_off OOB check (OneWifi lib/ovsdb/ovsdb_sync_api.c).
//	run_all_tests_ovsdb_get_update_result_count_off();

	// ovsdb_sync_get_uuid_and_count OOB check (OneWifi lib/ovsdb/ovsdb_sync_api.c).
//	run_all_tests_ovsdb_sync_get_uuid_and_count();

	// pgctrl_command OOB check (OneWifi lib/pktgen/pktgen.c).
//	run_all_tests_pgctrl_command();

	// onewifi_pktgen_is_running OOB check (OneWifi lib/pktgen/pktgen.c).
//	run_all_tests_pktgen_is_running();

	// pktgen_configure OOB check (OneWifi lib/pktgen/pktgen.c).
//	run_all_tests_pktgen_configure();

	// get_app_by_inst OOB check (OneWifi source/apps/wifi_apps_mgr.c).
//	run_all_tests_get_app_by_inst();

	// app_register OOB check (OneWifi source/apps/wifi_apps_mgr.c).
//	run_all_tests_app_register();

	// device_statistics_info OOB check (OneWifi source/apps/analytics/wifi_analytics.c).
//	run_all_tests_device_statistics_info();

	// analytics_event_hal_sta_conn_status OOB check (OneWifi source/apps/analytics/wifi_analytics.c).
//	run_all_tests_analytics_event_hal_sta_conn_status();

	// analytics_event_hal_assoc_device OOB check (OneWifi source/apps/analytics/wifi_analytics.c).
//	run_all_tests_analytics_event_hal_assoc_device();

	// analytics_event_hal_disassoc_device OOB check (OneWifi source/apps/analytics/wifi_analytics.c).
//	run_all_tests_analytics_event_hal_disassoc_device();

	// analytics_event_hal_scan_results OOB check (OneWifi source/apps/analytics/wifi_analytics.c).
//	run_all_tests_analytics_event_hal_scan_results();

	// analytics_event_hal_channel_change OOB check (OneWifi source/apps/analytics/wifi_analytics.c).
//	run_all_tests_analytics_event_hal_channel_change();

	// analytics_event_hal_potential_misconfiguration OOB check (OneWifi source/apps/analytics/wifi_analytics.c).
//	run_all_tests_analytics_event_hal_potential_misconfiguration();

	// analytics_event_wpa3_rfc OOB check (OneWifi source/apps/analytics/wifi_analytics.c).
//	run_all_tests_analytics_event_wpa3_rfc();

	// analytics_event_sta_connect_in_progress OOB check (OneWifi source/apps/analytics/wifi_analytics.c).
//	run_all_tests_analytics_event_sta_connect_in_progress();

	// analytics_event_trigger_disconnection_analytics OOB check (OneWifi source/apps/analytics/wifi_analytics.c).
//	run_all_tests_analytics_event_trigger_disconnection_analytics();

	// analytics_event_udhcp_ip_fail OOB check (OneWifi source/apps/analytics/wifi_analytics.c).
//	run_all_tests_analytics_event_udhcp_ip_fail();

	// analytics_event_new_bssid OOB check (OneWifi source/apps/analytics/wifi_analytics.c).
//	run_all_tests_analytics_event_new_bssid();

	// is_blaster_device_associated OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_is_blaster_device_associated();

	// DeviceCpuUtil_DataGet OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_DeviceCpuUtil_DataGet();

	// blaster_str_to_mac_bytes OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_blaster_str_to_mac_bytes();

	// active_msmt_log_message OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_active_msmt_log_message();

	// active_msmt_set_status_desc OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_active_msmt_set_status_desc();

	// process_active_msmt_diagnostics OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_process_active_msmt_diagnostics();

	// ActiveMsmtConfValidation OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_ActiveMsmtConfValidation();

	// SetActiveMsmtStepDstMac OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_SetActiveMsmtStepDstMac();

	// SetActiveMsmtStepSrcMac OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_SetActiveMsmtStepSrcMac();

	// convert_channel_width_to_str OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_convert_channel_width_to_str();

	// convert_variant_to_str OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_convert_variant_to_str();

	// DeviceMemory_DataGet OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_DeviceMemory_DataGet();

	// WiFiBlastClient OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_WiFiBlastClient();

	// process_request OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_process_request();

	// sample_blaster OOB check (OneWifi source/apps/blaster/wifi_blaster.c).
//	run_all_tests_sample_blaster();

	// printBlastMetricData OOB check (OneWifi source/apps/blaster/wifi_single_client_msmt.c).
//	run_all_tests_printBlastMetricData();

	// stream_client_msmt_data OOB check (OneWifi source/apps/blaster/wifi_single_client_msmt.c).
//	run_all_tests_stream_client_msmt_data();

	// cac_print OOB check (OneWifi source/apps/cac/wifi_cac.c).
//	run_all_tests_cac_print();

	// telemetry_event_cac OOB check (OneWifi source/apps/cac/wifi_cac.c).
//	run_all_tests_telemetry_event_cac();

	// cac_event_exec_timeout OOB check (OneWifi source/apps/cac/wifi_cac.c).
//	run_all_tests_cac_event_exec_timeout();

	// cac_event_hal_assoc_device OOB check (OneWifi source/apps/cac/wifi_cac.c).
//	run_all_tests_cac_event_hal_assoc_device();

	// cac_event_hal_disassoc_device OOB check (OneWifi source/apps/cac/wifi_cac.c).
//	run_all_tests_cac_event_hal_disassoc_device();

	// cac_mgmt_frame_hook OOB check (OneWifi source/apps/cac/wifi_cac.c).
//	run_all_tests_cac_mgmt_frame_hook();

	// process_csi OOB check (OneWifi source/apps/csi/wifi_csi.c).
//	run_all_tests_process_csi();

	// csi_start_fn OOB check (OneWifi source/apps/csi/wifi_csi.c).
//	run_all_tests_csi_start_fn();

	// csi_stop_fn OOB check (OneWifi source/apps/csi/wifi_csi.c).
//	run_all_tests_csi_stop_fn();

	// set_bus_csi_sta_maclist OOB check (OneWifi source/apps/csi/wifi_csi_analytics.c).
//	run_all_tests_set_bus_csi_sta_maclist();

	// webconfig_hal_csi_data_apply OOB check (OneWifi source/apps/csi/wifi_csi_analytics.c).
//	run_all_tests_webconfig_hal_csi_data_apply();

	// set_bus_csi_sub_enable_status OOB check (OneWifi source/apps/csi/wifi_csi_analytics.c).
//	run_all_tests_set_bus_csi_sub_enable_status();

	// pipe_read_oper_thread_func OOB check (OneWifi source/apps/csi/wifi_csi_analytics.c).
//	run_all_tests_pipe_read_oper_thread_func();

	// init_bus_subscription OOB check (OneWifi source/apps/csi/wifi_csi_analytics.c).
//	run_all_tests_init_bus_subscription();

	// start_sta_channel_scan OOB check (OneWifi source/apps/easyconnect/wifi_easyconnect.c).
//	run_all_tests_start_sta_channel_scan();
//	run_all_tests_easyconnect_init();
//	run_all_tests_em_get_radio_index_from_mac();
//	run_all_tests_em_get_vap_index_from_bssid();
//	run_all_tests_em_match_radio_index_to_policy_index();
//	run_all_tests_em_client_stats_store();
//	run_all_tests_prepare_sta_lins_metrics_data();
//	run_all_tests_assoc_client_response();
//	run_all_tests_em_prepare_scan_response_data();
//	run_all_tests_em_publish_stats_data();
//	run_all_tests_em_process_neighbour_data();
//	run_all_tests_radio_chan_stats_response();
//	run_all_tests_handle_sta_client_info();
//	run_all_tests_em_publish_failed_connection();
//	run_all_tests_em_handle_failed_connection();
//	run_all_tests_em_handle_disassoc_device();
//	run_all_tests_em_handle_sta_conn_status();
//	run_all_tests_em_config_channel_scan();
//	run_all_tests_em_process_beacon_rep();
//	run_all_tests_em_handle_action_frame();
//	run_all_tests_em_handle_connection_status();
//	run_all_tests_em_send_action_frame();
//	run_all_tests_em_init();
//	run_all_tests_em_deinit();
//	run_all_tests_is_harvester_device_associated();
//	run_all_tests_process_instant_msmt_monitor();
//	run_all_tests_process_instant_msmt_stop();
//	run_all_tests_process_instant_msmt_start();
//	run_all_tests_monitor_enable_instant_msmt();
//	run_all_tests_harvester_str_to_mac_bytes();
//	run_all_tests_instant_msmt_macAddr();
//	run_all_tests_webconfig_harvester_apply();
//	run_all_tests_levl_csi_status_publish();
//	run_all_tests_schedule_from_pending_map_locked();
//	run_all_tests_get_max_probe_ttl_cnt();
//	run_all_tests_apps_probe_req_frame_event();
//	run_all_tests_apps_auth_frame_event();
//	run_all_tests_apps_assoc_req_frame_event();
//	run_all_tests_apps_reassoc_req_frame_event();
//	run_all_tests_process_levl_sounding_timeout();
//	run_all_tests_schedule_mac_for_sounding_locked();
//	run_all_tests_levl_csi_publish();
//	run_all_tests_process_levl_csi();
//	run_all_tests_levl_disassoc_device_event();
//	run_all_tests_levl_event_webconfig_set_data();
//	run_all_tests_process_csi_stop_levl_locked();
//	run_all_tests_radio_temperature_response();
//	run_all_tests_levl_get_handler();
//	run_all_tests_levl_set_handler();
//	run_all_tests_levl_init();
//	run_all_tests_link_quality_init();

	// analyze_client_assoc (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp).
//	run_all_tests_analyze_client_assoc();

	// analyze_beacon_metrics_query (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp).
//	run_all_tests_analyze_beacon_metrics_query();

	// cmd_channelselect (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The last 3 cases are
	// expected to abort and run in forked children, so the ASan report is visible and the run continues.
//	run_all_tests_cmd_channelselect();

	// cmd_setssid (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp).
//	run_all_tests_cmd_setssid();

	// cmd_beaconmetricsquery (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The last 4 cases were crashes (fixed);
	// expected to abort and run in forked children, so the ASan report is visible and the run continues.
//	run_all_tests_cmd_beaconmetricsquery();

	// device_tget_inner (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_device_tget_inner();

	// wf6ap_get_inner (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_wf6ap_get_inner();

	// cmd_channelscan (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_cmd_channelscan();

	// cmd_clientassocctrlrequest (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_cmd_clientassocctrlrequest();

	// cmd_clientsteer (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_cmd_clientsteer();

	// cmd_steerwifibh (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_cmd_steerwifibh();

	// cmd_unassocstalinkmetricsquery (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_cmd_unassocstalinkmetricsquery();

	// cmd_disassociate (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
run_all_tests_cmd_disassociate();

	// curops_get_inner (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_curops_get_inner();

	// device_get_inner (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_device_get_inner();

	// radio_tget_params (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_radio_tget_params();

	// wf6ap_tget_params (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_wf6ap_tget_params();

	// handle_failed_conn_msg (unified-wifi-mesh src/ctrl/em_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_handle_failed_conn_msg();

	// analyze_unassoc_sta_metrics_query (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp): wrong-behaviour
	// cases only (the handler already caps every count), the failing [spec] cases are left failing.
//	run_all_tests_analyze_unassoc_sta_metrics_query();

	// bss_tget_params (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_bss_tget_params();

	// sta_tget_params (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_sta_tget_params();

	// bstamld_get_inner (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_bstamld_get_inner();

	// radio_get_inner (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_radio_get_inner();

	// analyze_remove_device (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_analyze_remove_device();

	// get_sta_vht_caps_str (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* case runs last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks it).
//	run_all_tests_get_sta_vht_caps_str();

	// dev_test_decode (unified-wifi-mesh src/ctrl/em_dev_test_ctrl.cpp, em_dev_test_t::decode). The crash_* case runs last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks it).
//	run_all_tests_dev_test_decode();

	// get_sta_ht_caps_str (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* case runs last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks it).
//	run_all_tests_get_sta_ht_caps_str();

	// ssid_tget_inner (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_ssid_tget_inner();

	// stamld_tget_params (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_stamld_tget_params();

	// apmld_tget_params (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
//	run_all_tests_apmld_tget_params();

	// rcaps_get_inner (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
	// run_all_tests_rcaps_get_inner();
	// sta_get_inner (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED so the plain make aborts with the ASan report; FORK_CRASH=1 forks each one.
	// run_all_tests_sta_get_inner();
	// bss_get_inner (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
	// run_all_tests_bss_get_inner();
	// affsta_get_inner (unified-wifi-mesh src/ctrl/dm_easy_mesh_ctrl.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
	// run_all_tests_affsta_get_inner();
	// create_node (unified-wifi-mesh src/em/em_mgr.cpp). The crash_* case runs last and UNFORKED:
	// a plain make prints the PASS/FAIL lines and stops at the terminate (FORK_CRASH=1 forks it).
	// run_all_tests_create_node();
	// string_to_macbytes (unified-wifi-mesh src/dm/dm_easy_mesh.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
	// run_all_tests_string_to_macbytes();
	// create_cac_cap_tlv (unified-wifi-mesh src/em/em.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
	// run_all_tests_create_cac_cap_tlv();
	// nodes_listener (unified-wifi-mesh src/em/em_mgr.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
	// run_all_tests_nodes_listener();
	// set_bp_filter (unified-wifi-mesh src/em/em.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
	// run_all_tests_set_bp_filter();
	// create_data_model (unified-wifi-mesh src/dm/dm_easy_mesh_list.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
	// run_all_tests_create_data_model();
	// dm_bss_t::encode (unified-wifi-mesh src/dm/dm_bss.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the ASan report (FORK_CRASH=1 forks each).
	// run_all_tests_dm_bss_encode();
	// dm_policy_list_t::sync_db (unified-wifi-mesh src/dm/dm_policy_list.cpp). The crash_* cases run last and
	// UNFORKED: a plain make prints the PASS/FAIL lines and stops with the report (FORK_CRASH=1 forks each).
	// run_all_tests_policy_sync_db();
	// dm_sta_list_t::compare_db (unified-wifi-mesh src/dm/dm_sta_list.cpp). The clamp_* cases run last and UNFORKED:
	// a plain make stops with the ASan report (FORK_CRASH=1 forks each).
	// run_all_tests_sta_compare_db();
	// dm_policy_list_t::update_db (unified-wifi-mesh src/dm/dm_policy_list.cpp). The clamp_* / rej_* cases run last and
	// UNFORKED: a plain make stops with the ASan report (FORK_CRASH=1 forks each).
	// run_all_tests_policy_update_db();
	// dm_network_list_t::sync_db (unified-wifi-mesh src/dm/dm_network_list.cpp). The crash_* cases run last and
	// UNFORKED: a plain make stops with the ASan report (FORK_CRASH=1 forks each).
	// run_all_tests_network_sync_db();
	// dm_network_ssid_list_t::sync_db (unified-wifi-mesh src/dm/dm_network_ssid_list.cpp). The crash_* cases run last and
	// UNFORKED: a plain make stops with the report (FORK_CRASH=1 forks each).
	// run_all_tests_network_ssid_sync_db();
	// dm_network_t::init (unified-wifi-mesh src/dm/dm_network.cpp): no abort found, only wrong-behaviour cases.
	// run_all_tests_network_init();
	// dm_op_class_list_t::sync_db (unified-wifi-mesh src/dm/dm_op_class_list.cpp). The crash_* cases run last and
	// UNFORKED: a plain make stops with the report (FORK_CRASH=1 forks each).
	// run_all_tests_opclass_sync_db();
	// dm_op_class_list_t::update_db (unified-wifi-mesh src/dm/dm_op_class_list.cpp). The clamp_* / rej_* cases run last and
	// UNFORKED: a plain make stops with the report (FORK_CRASH=1 forks each).
	// run_all_tests_opclass_update_db();
	// dm_sta_list_t::sync_db (unified-wifi-mesh src/dm/dm_sta_list.cpp). The crash_* cases run last and
	// UNFORKED: a plain make stops with the ASan report (FORK_CRASH=1 forks each).
	// run_all_tests_sta_sync_db();
	// dm_bss_list_t::sync_db (unified-wifi-mesh src/dm/dm_bss_list.cpp). The crash_* cases run last and
	// UNFORKED: a plain make stops with the report (FORK_CRASH=1 forks each).
	// run_all_tests_bss_sync_db();
	// dm_easy_mesh_t::encode_config_reset (unified-wifi-mesh src/dm/dm_easy_mesh.cpp). The crash_* cases run last and
	// UNFORKED: a plain make stops with the report (FORK_CRASH=1 forks each).
	// run_all_tests_config_reset();
	// dm_easy_mesh_t::print_config (unified-wifi-mesh src/dm/dm_easy_mesh.cpp). The crash_* cases run last and
	// UNFORKED: a plain make stops with the report (FORK_CRASH=1 forks each).
	// run_all_tests_print_config();
	// dm_radio_cap_list_t::update_db (unified-wifi-mesh src/dm/dm_radio_cap_list.cpp). The crash_* cases run last and
	// UNFORKED: a plain make stops with the report (FORK_CRASH=1 forks each).
	// run_all_tests_radio_cap_update_db();
	// em_crypto_t::hash_to_hex_string (unified-wifi-mesh src/em/crypto/em_crypto.cpp). The crash_* cases run last and
	// UNFORKED: a plain make stops with the report (FORK_CRASH=1 forks each).
	// run_all_tests_hash_hex();
	// em_crypto_t::wps_key_derivation_function (unified-wifi-mesh src/em/crypto/em_crypto.cpp). The crash_* cases run last and
	// UNFORKED: a plain make stops with the report (FORK_CRASH=1 forks each).
	// run_all_tests_wps_kdf();
	// em_crypto_t::kdf_hash_length (unified-wifi-mesh src/em/crypto/em_crypto.cpp). The crash_* cases run last and
	// UNFORKED: a plain make stops with the report (FORK_CRASH=1 forks each).
	// run_all_tests_kdf_len();
	// em_crypto_t::aes_key_unwrap (unified-wifi-mesh src/em/crypto/em_crypto.cpp). The crash_* cases run last and
	// UNFORKED: a plain make stops with the report (FORK_CRASH=1 forks each).
	// run_all_tests_key_unwrap();
	// em_crypto_t::ec_key_from_base64_der (unified-wifi-mesh src/em/crypto/em_crypto.cpp). The crash_* cases run last and
	// UNFORKED: a plain make stops with the report (FORK_CRASH=1 forks each).
	// run_all_tests_ec_b64key();
	// main of unified-wifi-mesh src/validation_test.cpp (interactive message validation tool). Wrong behaviour only, no
	// crash case: the [spec] cases stay failing and the handler is left original.
	// run_all_tests_validation_main();
	// main of unified-wifi-mesh src/network_optimiser/test_tr181.cpp (TR-181 test tool). The crash_* case runs last and
	// UNFORKED: a plain make stops with the report (FORK_CRASH=1 forks it).
	// run_all_tests_tr181_main();
	// memwraptool_event_webconfig_set_data (OneWifi source/apps/memwraptool/wifi_memwraptool.c). No crash case: cmd[256] is filled by a bounded
	// snprintf; one wrong-behaviour case (unsigned values printed with %d) stays failing and the handler is left original.
	// run_all_tests_memwraptool_event_webconfig_set_data();
	// memwraptool_monitor_done_event (OneWifi source/apps/memwraptool/wifi_memwraptool.c). No crash case: cmd[256] is filled by a bounded
	// snprintf; wrong-behaviour cases (unsigned values printed with %d) stay failing and the handler is left original.
	// run_all_tests_memwraptool_monitor_done_event();
	// csi_del_session (OneWifi source/apps/motion/wifi_motion.c). No crash case: fifo_path[64] is filled by a bounded snprintf.
	// run_all_tests_csi_del_session();
	// csi_get_handler (OneWifi source/apps/motion/wifi_motion.c). No crash case: tmp_cli_list[128] holds at most 5 macs (5 * 13 bytes).
	// run_all_tests_csi_get_handler();
	// csi_get_session (OneWifi source/apps/motion/wifi_motion.c). Crash cases fixed (fix 1 NULL session queue, fix 2 failed queue_push); the rej_* cases now pass.
	// run_all_tests_csi_get_session();
	// csi_set_client_mac (OneWifi source/apps/motion/wifi_motion.c). The short_tokens_* cases run last and UNFORKED: a plain make stops with the report.
	// run_all_tests_csi_set_client_mac();
	// csi_set_handler (OneWifi source/apps/motion/wifi_motion.c). The ml_*_macs cases run last and UNFORKED: a plain make stops with the report.
	// run_all_tests_csi_set_handler();
	// do_pipe_publish (OneWifi source/apps/motion/wifi_motion.c)
	// run_all_tests_do_pipe_publish();
	// eventHandler (OneWifi source/apps/motion/wifi_motion.c). The NULL-argument cases run last and UNFORKED: a plain make stops with the report.
	// run_all_tests_eventHandler();
	// motion_init (OneWifi source/apps/motion/wifi_motion.c). The app_null cases run last and UNFORKED: a plain make stops with the report.
	// run_all_tests_motion_init();
	// pipeSignalHandler (OneWifi source/apps/motion/wifi_motion.c)
	// run_all_tests_pipeSignalHandler();
	// process_csi_data (OneWifi source/apps/motion/wifi_motion.c). The dev_data_null case runs last and UNFORKED: a plain make stops with the report.
	// run_all_tests_process_csi_data();
	// webconfig_hal_csi_apply (OneWifi source/apps/motion/wifi_motion.c). The count_* / malloc / data_null cases run last and UNFORKED: a plain make stops with the report.
	// run_all_tests_webconfig_hal_csi_apply();
	// off_chan_scan_init (OneWifi source/apps/ocs/wifi_ocs.c). The ctrl_null / mgr_null / radio_index / country_code cases run last and UNFORKED: a plain make stops with the report.
	// run_all_tests_off_chan_scan_init();
	// assoc_client_response, sm copy (OneWifi source/apps/sm/wifi_sm.c; the em copy keeps its own harness). The crash cases run last and UNFORKED: a plain make stops with the report.
	// run_all_tests_assoc_client_response_sm();
	// client_hal_to_sample (OneWifi source/apps/sm/sm_client_cache.c). The crash cases run last and UNFORKED: a plain make stops with the report.
	// run_all_tests_client_hal_to_sample();
	// client_sample_add (OneWifi source/apps/sm/sm_client_cache.c). The crash cases run last and UNFORKED: a plain make stops with the report.
	run_all_tests_client_sample_add();
	return 0;
}
