/*
 * TEST RUNNER: rbusEvent_SubscribeRawData_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the eventName string, the stand-in handle, and - through a hook that lives here - behind the
 * subscription wrapper, subscription and event name that the subscribe stand-in adds to eventSubs; rawDataTopic[256] is covered by ASan's stack redzones. PASS = the return code
 * and the ordered calls equal the CORRECT behaviour built here by an independent reference. RSR_ONLY=<name> runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

static char why[500];
static std::vector<std::pair<void *, size_t> > hooked;
static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}
static void hook(void *si, void *sub, void *name)
{
	gp(si, sizeof(rbusEventSubscriptionInternal_t), true); gp(sub, sizeof(rbusEventSubscription_t), true); gp(name, strlen((char *)name) + 1, true);
	hooked.push_back({si, sizeof(rbusEventSubscriptionInternal_t)}); hooked.push_back({sub, sizeof(rbusEventSubscription_t)}); hooked.push_back({name, strlen((char *)name) + 1});
}
static std::string join(const std::vector<std::string> &v) { std::string s; for (auto &x : v) s += x + ","; return s; }

static int run(const rsrd_case_t *tc)
{
	std::string ev = tc->evlen ? "Device." + std::string((size_t)tc->evlen - 7, 'e') : std::string("Device.Ev");
	rsrd_calls.clear(); rsrd_sub_rc = tc->sub_rc; rsrd_nosub = tc->nosub; rsrd_priv = tc->priv; rsrd_haslist = tc->haslist; rsrd_rem_rc = tc->rem_rc; rsrd_add_rc = tc->add_rc; rsrd_last_sub = NULL;
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD); memset(h, 0, sizeof(*h)); h->m_handleType = tc->htype ? 0xE0E0 : 0xD0D0;
	if (tc->nulls != 4) rtVector_Create(&h->eventSubs);
	char *name = mkstr(ev);
	rbusHandle_t hnd = tc->nulls == 1 ? NULL : (rbusHandle_t)h; const char *np = tc->nulls == 2 ? NULL : name; rbusEventHandler_t hd = tc->nulls == 3 ? NULL : (rbusEventHandler_t)rsrd_user_handler;
	hooked.clear(); rsrd_hook = hook;
	gp(h, sizeof(*h), true); gp(name, strlen(name) + 1, true);
	rbusError_t ret = rbusEvent_SubscribeRawData(hnd, np, hd, (void *)0x1234, tc->timeout);
	gp(h, sizeof(*h), false); gp(name, strlen(name) + 1, false); for (auto &b : hooked) gp(b.first, b.second, false);
	printf("    ret %d, %zu calls\n", (int)ret, rsrd_calls.size()); fflush(stdout);

	/* reference */
	rbusError_t wret = RBUS_ERROR_SUCCESS; std::vector<std::string> want; const char *sid = "321";
	if (tc->nulls >= 1 && tc->nulls <= 3) wret = RBUS_ERROR_INVALID_INPUT;
	else if (tc->htype) wret = RBUS_ERROR_INVALID_HANDLE;
	else {
		want.push_back("subscribe:" + ev + "|" + std::to_string(tc->timeout) + "|-0,0|raw1");
		if (tc->sub_rc) wret = (rbusError_t)tc->sub_rc;
		else {
			bool wrapper = !tc->nosub && tc->nulls != 4; std::string topic = "rawdata." + ev;
			if (tc->priv) {
				if (wrapper) { want.push_back("has:" + topic); if (tc->haslist) want.push_back("removelistener:" + topic + "|" + sid); }
				if (wrapper) { want.push_back(std::string("addprivate:") + ev + "|" + sid + "|cb|sub"); wret = (rbusError_t)tc->add_rc; } else wret = RBUS_ERROR_INVALID_INPUT;
			} else {
				if (wrapper) { want.push_back("addlistener:" + topic + "|" + sid + "|cb|sub"); wret = (rbusError_t)tc->add_rc; } else wret = RBUS_ERROR_INVALID_INPUT;
			}
		}
	}
	if (ret != wret) { snprintf(why, sizeof(why), "returned %d, expected %d", (int)ret, (int)wret); return 0; }
	if (rsrd_calls != want) { snprintf(why, sizeof(why), "calls \"%.220s\", expected \"%.220s\"", join(rsrd_calls).c_str(), join(want).c_str()); return 0; }
	return 1;
}

extern "C" void run_all_tests_rbusEvent_SubscribeRawData(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("RSR_ONLY");
	for (int i = 0; rsrd_suite[i].test_name != NULL; i++) {
		rsrd_case_t *test = &rsrd_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rbusEvent_SubscribeRawData: %d cases, %d passed, %d failed\n", pass + fail, pass, fail);
}
