/*
 * TEST RUNNER: create_direct_connection_callback_handler_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind every elementNode and name string of the element tree, the stand-in handle, the stand-in
 * connection and its inbox string, and the response pointer cell; and - behind the end of the request message data (the buffer returned by rbusMessage_ToBytes) - the unused
 * tail of the msgpack buffer, so a read past the end of the conf string (strrchr from conf + 6) is reported by ASan as use-after-poison. ip[128] / daemonAddress[256] are
 * covered by ASan's stack redzones. PASS = the response and the private-listener call equal the CORRECT behaviour built here by an independent reference (the random port is
 * checked as a number >= 8080). crash_* cases ABORT on the original: they run last and unforked (CDC_ONLY=<name> runs one case, FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include "rbuscore_message.h"
#include "rbuscore_types.h"

extern char* __progname;
struct cdc_conn { const char *inbox_name; };
static char why[400];
static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}
struct cdctree { std::vector<elementNode *> nodes; std::vector<char *> strs; };
static elementNode *cdcmk(cdctree &t, const char *name, const std::string &full, elementNode *parent)
{
	elementNode *n = (elementNode *)malloc(sizeof(*n) + ROD_GUARD); memset(n, 0, sizeof(*n));
	n->name = mkstr(name); n->fullName = mkstr(full); n->parent = parent;
	pthread_mutex_init(&n->elmMutex, NULL);
	if (parent) { elementNode **l = &parent->child; while (*l) l = &(*l)->nextSibling; *l = n; }
	t.nodes.push_back(n); t.strs.push_back(n->name); t.strs.push_back(n->fullName);
	return n;
}

static int run(const cdc_case_t *tc, int fork_it)
{
	cdctree t; cdc_map.clear(); cdc_calls.clear();
	elementNode *root = (elementNode *)malloc(sizeof(*root) + ROD_GUARD); memset(root, 0, sizeof(*root)); pthread_mutex_init(&root->elmMutex, NULL);
	root->name = mkstr(""); root->fullName = mkstr(""); t.nodes.push_back(root); t.strs.push_back(root->name); t.strs.push_back(root->fullName);
	elementNode *dev = cdcmk(t, "Device", "Device", root);
	elementNode *prop = cdcmk(t, "Prop", "Device.Prop", dev);
	cdc_map.push_back(std::make_pair(std::string("Device.Prop"), prop));
	std::string consumer = std::string(tc->cn) + std::string((size_t)tc->cnpad, 'c');
	std::string conf = std::string(tc->conf_pre) + std::string((size_t)tc->conf_pad, 'h') + tc->conf_post;
	rbusMessage rq0 = NULL; rbusMessage_Init(&rq0);
	if (tc->bad != 3) { rbusMessage_SetString(rq0, consumer.c_str()); rbusMessage_SetInt32(rq0, 4242); }
	if (tc->bad == 0 || tc->bad == 2) rbusMessage_SetString(rq0, tc->param);
	if (tc->bad == 0) rbusMessage_SetString(rq0, conf.c_str());
	uint8_t *rb = NULL; uint32_t rn = 0; rbusMessage_ToBytes(rq0, &rb, &rn);
	rbusMessage req = NULL; rbusMessage_FromBytes(&req, rb, rn);
	uint8_t *qb = NULL; uint32_t qn = 0; rbusMessage_ToBytes(req, &qb, &qn);
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD); memset(h, 0, sizeof(*h)); h->elementRoot = root;
	struct cdc_conn *cn = (struct cdc_conn *)malloc(sizeof(*cn) + ROD_GUARD); cn->inbox_name = mkstr("inbox.7"); h->m_connection = tc->nulls == 4 ? NULL : cn;
	rbusMessage *rcell = (rbusMessage *)malloc(sizeof(rbusMessage) + ROD_GUARD); *rcell = NULL;
	rbusHandle_t hnd = tc->nulls == 1 ? NULL : (rbusHandle_t)h; rbusMessage rqa = tc->nulls == 2 ? NULL : req; rbusMessage *rsp = tc->nulls == 3 ? NULL : rcell;
	for (elementNode *n : t.nodes) gp(n, sizeof(*n), true);
	for (char *s : t.strs) gp(s, strlen(s) + 1, true);
	gp(h, sizeof(*h), true); gp(cn, sizeof(*cn), true); gp(cn->inbox_name, strlen(cn->inbox_name) + 1, true); gp(rcell, sizeof(rbusMessage), true);
	size_t tail = qn < 8000 ? 8192 - qn : 0; if (tail > ROD_GUARD) tail = ROD_GUARD;
	if (tail) __asan_poison_memory_region(qb + qn, tail);
	__asan_unpoison_memory_region(rcell, sizeof(rbusMessage));   /* the handler writes *response */
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { _create_direct_connection_callback_handler(hnd, rqa, rsp); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	_create_direct_connection_callback_handler(hnd, rqa, rsp);
	for (elementNode *n : t.nodes) gp(n, sizeof(*n), false);
	for (char *s : t.strs) gp(s, strlen(s) + 1, false);
	gp(h, sizeof(*h), false); gp(cn, sizeof(*cn), false); gp(cn->inbox_name, strlen(cn->inbox_name) + 1, false);
	if (tail) __asan_unpoison_memory_region(qb + qn, tail);
	if (tc->nulls == 3) return 1;   /* a NULL response pointer: only must not be touched */
	int32_t gret = -1; const char *g1 = NULL, *g2 = NULL;
	if (*rcell) { rbusMessage_GetInt32(*rcell, &gret); rbusMessage_GetString(*rcell, &g1); rbusMessage_GetString(*rcell, &g2); }
	printf("    response ret %d, %zu listener calls\n", gret, cdc_calls.size()); fflush(stdout);

	/* reference */
	int want_ret = RBUSCORE_SUCCESS; std::string want_addr, want_prefix;
	if (tc->nulls == 1 || tc->nulls == 2 || tc->nulls == 4 || tc->bad != 0) want_ret = RBUSCORE_ERROR_INVALID_PARAM;
	else if (std::string(tc->param) != "Device.Prop") want_ret = RBUSCORE_ERROR_ENTRY_NOT_FOUND;
	else if (conf.compare(0, 4, "unix") == 0) { want_addr = std::string("unix:///tmp/.direct_") + __progname + "_" + consumer; if (want_addr.size() > 255) want_addr.resize(255); }
	else {
		size_t p = conf.size() >= 6 ? conf.rfind(':') : std::string::npos;
		if (conf.size() < 6 || p == std::string::npos || p < 6 || p > 127) want_ret = RBUSCORE_ERROR_INVALID_PARAM;
		else want_prefix = conf.substr(0, p) + ":";
	}
	if (gret != want_ret) { snprintf(why, sizeof(why), "response ret %d, expected %d", gret, want_ret); return 0; }
	if (want_ret != RBUSCORE_SUCCESS) { if (!cdc_calls.empty()) { snprintf(why, sizeof(why), "listener started on a refused request"); return 0; } return 1; }
	if (cdc_calls.size() != 1) { snprintf(why, sizeof(why), "%zu listener calls, expected 1", cdc_calls.size()); return 0; }
	if (!g1 || strcmp(g1, "inbox.7") != 0) { snprintf(why, sizeof(why), "return address \"%.40s\", expected inbox.7", g1 ? g1 : "(null)"); return 0; }
	std::string addr = g2 ? g2 : "";
	if (cdc_calls[0].addr != addr || cdc_calls[0].consumer != consumer || cdc_calls[0].param != "Device.Prop") { snprintf(why, sizeof(why), "listener call / response address differ"); return 0; }
	if (!want_prefix.empty()) {
		if (addr.compare(0, want_prefix.size(), want_prefix) != 0) { snprintf(why, sizeof(why), "address \"%.60s\", expected prefix \"%.60s\"", addr.c_str(), want_prefix.c_str()); return 0; }
		long port = strtol(addr.c_str() + want_prefix.size(), NULL, 10);
		if (port < 8080 || port > 65534 || addr.find_first_not_of("0123456789", want_prefix.size()) != std::string::npos) { snprintf(why, sizeof(why), "port in \"%.60s\" not a number >= 8080", addr.c_str()); return 0; }
	}
	else if (addr != want_addr) { snprintf(why, sizeof(why), "address \"%.60s\"(%zu), expected \"%.60s\"(%zu)", addr.c_str(), addr.size(), want_addr.c_str(), want_addr.size()); return 0; }
	return 1;
}

extern "C" void run_all_tests_create_direct_connection_callback_handler(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("CDC_ONLY");
	for (int i = 0; cdc_suite[i].test_name != NULL; i++) {
		cdc_case_t *test = &cdc_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("_create_direct_connection_callback_handler: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
