/*
 * TEST RUNNER: rbus_close_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the handle struct, its componentName string, every subscription object and its event name,
 * the provider-subscription and element-tree blocks, and every other open handle with its name; the objects the function frees are plain heap blocks, so ASan reports a double
 * free / use-after-free / invalid free; filename[256] is covered by ASan's stack redzones. PASS = the return code, the ordered stand-in calls, the handle list and the marker
 * file equal the CORRECT behaviour built here by an independent reference. RC_ONLY=<name> runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

static char why[500];
static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}
static rbusHandle_t mkhandle(const std::string &name, int id)
{
	struct _rbusHandle *h = (struct _rbusHandle *)calloc(1, sizeof(struct _rbusHandle) + ROD_GUARD);
	h->componentName = mkstr(name); h->componentId = id; h->m_handleType = 0xD0D0;
	pthread_mutex_init(&h->handle_eventSubsMutex, NULL); pthread_mutex_init(&h->handle_subsMutex, NULL);
	return h;
}
static std::string join(const std::vector<std::string> &v) { std::string s; for (auto &x : v) s += x + ","; return s; }
typedef struct { bool dirty; bool rawData; rbusEventSubscription_t *sub; uint32_t subscriptionId; } rcsub_t;

static int run(const rclose_case_t *tc)
{
	std::string name = std::string("compA") + std::string((size_t)tc->namepad, 'n');
	rclose_list.clear(); rclose_calls.clear(); rclose_unreg_rc = tc->unreg_rc; rclose_broker_rc = tc->broker_rc;
	std::vector<rbusHandle_t> others;
	for (int i = 0; i < tc->others; i++) { rbusHandle_t o = mkhandle("other" + std::to_string(i), 700 + i); others.push_back(o); rclose_list.push_back(o); }
	rbusHandle_t h = mkhandle(name, tc->compid);
	if (tc->nulls != 2) rclose_list.push_back(h);
	std::vector<void *> poisoned_blocks; std::vector<size_t> psz;
	if (tc->nsubs || true) rtVector_Create(&h->eventSubs);
	for (int i = 0; i < tc->nsubs; i++) {
		rcsub_t *si = (rcsub_t *)malloc(sizeof(rcsub_t) + ROD_GUARD); memset(si, 0, sizeof(*si));
		rbusEventSubscription_t *sub = (rbusEventSubscription_t *)calloc(1, sizeof(rbusEventSubscription_t) + ROD_GUARD);
		sub->eventName = mkstr("Device.Ev" + std::to_string(i));
		si->sub = sub; si->subscriptionId = (tc->notfound >> i) & 1;
		rtVector_PushBack(h->eventSubs, si);
	}
	if (tc->msgcb) rtVector_Create(&h->messageCallbacks);
	if (tc->subs) h->subscriptions = malloc(16);
	if (tc->root) h->elementRoot = (struct _elementNode *)malloc(sizeof(elementNode));
	char fn[300]; snprintf(fn, sizeof(fn), "/tmp/.rbus/%d_%d", (int)getpid(), tc->compid);
	if (tc->marker) { FILE *f = fopen(fn, "w"); if (f) fclose(f); }
	rbusHandle_t arg = tc->nulls == 1 ? NULL : h;
	/* poison */
	gp(h, sizeof(*h), true); gp(h->componentName, strlen(h->componentName) + 1, true);
	for (size_t i = 0; h->eventSubs && i < (size_t)tc->nsubs; i++) { rcsub_t *si = (rcsub_t *)rtVector_At(h->eventSubs, i); gp(si, sizeof(*si), true); gp(si->sub, sizeof(*si->sub), true); gp(si->sub->eventName, strlen(si->sub->eventName) + 1, true); }
	if (tc->subs) gp(h->subscriptions, 16, true);
	if (tc->root) gp(h->elementRoot, sizeof(elementNode), true);
	for (rbusHandle_t o : others) { gp(o, sizeof(*o), true); gp(o->componentName, strlen(o->componentName) + 1, true); }
	/* the pieces the function writes / frees through the handle are accessed by the function: unpoison the guard of the handle only for its own writes is not needed, the guard is behind them */
	rbusError_t ret = rbus_close(arg);
	bool closed = (tc->nulls == 0);
	for (rbusHandle_t o : others) { gp(o, sizeof(*o), false); gp(o->componentName, strlen(o->componentName) + 1, false); }
	printf("    ret %d, %zu calls, %zu open handles\n", (int)ret, rclose_calls.size(), rclose_list.size()); fflush(stdout);

	/* reference */
	std::vector<std::string> want; rbusError_t wret = RBUS_ERROR_SUCCESS; size_t wlist = (size_t)tc->others + (tc->nulls == 2 ? 0 : 1);
	if (tc->nulls == 1) wret = RBUS_ERROR_INVALID_INPUT;
	else if (tc->nulls == 2) wret = RBUS_ERROR_INVALID_HANDLE;
	else {
		for (int i = 0; i < tc->nsubs; i++) want.push_back("unsub:Device.Ev" + std::to_string(i));
		if (tc->msgcb) want.push_back("listeners");
		if (tc->subs) want.push_back("subsdestroy");
		want.push_back("valuechange"); want.push_back("async");
		if (tc->root) want.push_back("freeelem");
		want.push_back("unreg:" + name); if (tc->unreg_rc) wret = RBUS_ERROR_INVALID_HANDLE;
		want.push_back("remove"); wlist--;
		if (wlist == 0) { want.push_back("closebroker"); if (tc->broker_rc) wret = RBUS_ERROR_BUS_ERROR; want.push_back("pre:0"); }
	}
	/* cleanup of what a refused call leaves behind (it is not freed by the function) */
	auto cleanup = [&]() { if (!closed) { gp(h, sizeof(*h), false); gp(h->componentName, strlen(h->componentName) + 1, false);
		for (size_t i = 0; h->eventSubs && i < (size_t)tc->nsubs; i++) { rcsub_t *si = (rcsub_t *)rtVector_At(h->eventSubs, i); gp(si, sizeof(*si), false); gp(si->sub, sizeof(*si->sub), false); gp(si->sub->eventName, strlen(si->sub->eventName) + 1, false); }
		if (tc->subs) gp(h->subscriptions, 16, false); if (tc->root) gp(h->elementRoot, sizeof(elementNode), false); } };
	cleanup();
	int ok = 1;
	if (ret != wret) { snprintf(why, sizeof(why), "returned %d, expected %d", (int)ret, (int)wret); ok = 0; }
	else if (rclose_calls != want) { snprintf(why, sizeof(why), "calls \"%.150s\", expected \"%.150s\"", join(rclose_calls).c_str(), join(want).c_str()); ok = 0; }
	else if (rclose_list.size() != wlist) { snprintf(why, sizeof(why), "%zu handles left in the list, expected %zu", rclose_list.size(), wlist); ok = 0; }
	else if (closed && access(fn, F_OK) == 0) { snprintf(why, sizeof(why), "marker file %s still exists", fn); ok = 0; }
	else if (!closed && tc->marker && access(fn, F_OK) != 0) { snprintf(why, sizeof(why), "marker file removed by a refused close"); ok = 0; }
	if (tc->marker) remove(fn);
	return ok;
}

extern "C" void run_all_tests_rbus_close(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("RC_ONLY");
	for (int i = 0; rclose_suite[i].test_name != NULL; i++) {
		rclose_case_t *test = &rclose_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rbus_close: %d cases, %d passed, %d failed\n", pass + fail, pass, fail);
}
