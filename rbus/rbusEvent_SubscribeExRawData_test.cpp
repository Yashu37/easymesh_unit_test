/*
 * TEST RUNNER: rbusEvent_SubscribeExRawData_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the subscription array, every event name string, the stand-in handle, and - through a hook
 * that lives here - behind the wrapper, subscription and event name that the subscribe stand-in adds to eventSubs; rawDataTopic[256] is covered by ASan's stack redzones. PASS =
 * the return code and the ordered calls equal the CORRECT behaviour built here by an independent reference (spec_* rows check the single property named in the constructor).
 * crash_* cases ABORT on the original: they run last and unforked (RSX_ONLY=<name> runs one case, FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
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

static int run(const rsx_case_t *tc, int fork_it)
{
	std::vector<std::string> names;
	for (int i = 0; i < 3; i++) names.push_back(i == 0 && tc->evlen ? "Device." + std::string((size_t)tc->evlen - 7, 'e') : "Device.Ev" + std::to_string(i));
	rsx_calls.clear(); rsx_idx = 0; rsx_last_sub = NULL; rsx_nosub = tc->nosub; rsx_priv = tc->priv; rsx_haslist = tc->haslist; rsx_rem_rc = tc->rem_rc;
	for (int i = 0; i < 3; i++) { rsx_sub_rc[i] = tc->sub_rc[i]; rsx_add_rc[i] = tc->add_rc[i]; }
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD); memset(h, 0, sizeof(*h)); h->m_handleType = tc->htype ? 0xE0E0 : 0xD0D0;
	rtVector_Create(&h->eventSubs); pthread_mutex_init(&h->handle_eventSubsMutex, NULL);
	size_t cnt = tc->n > 0 ? (size_t)tc->n : 1; if (cnt > 3) cnt = 3;
	rbusEventSubscription_t *arr = (rbusEventSubscription_t *)calloc(cnt, sizeof(*arr)); arr = (rbusEventSubscription_t *)realloc(arr, cnt * sizeof(*arr) + ROD_GUARD);
	std::vector<char *> strs;
	for (size_t i = 0; i < cnt; i++) {
		memset(&arr[i], 0, sizeof(arr[i]));
		char *nm = (tc->nulls == 3 && i == 0) ? NULL : mkstr(names[i]); if (nm) strs.push_back(nm);
		arr[i].eventName = nm; arr[i].handler = ((tc->nohandler >> i) & 1) ? NULL : (void *)rsx_user_handler; arr[i].userData = (void *)(0x100 + i); arr[i].interval = 10 + (uint32_t)i; arr[i].duration = 20 + (uint32_t)i; arr[i].publishOnSubscribe = (i & 1);
	}
	rbusHandle_t hnd = tc->nulls == 1 ? NULL : (rbusHandle_t)h; rbusEventSubscription_t *sp = tc->nulls == 2 ? NULL : arr;
	hooked.clear(); rsx_hook = hook;
	gp(h, sizeof(*h), true); gp(arr, cnt * sizeof(*arr), true); for (char *s : strs) gp(s, strlen(s) + 1, true);
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { rbusEvent_SubscribeExRawData(hnd, sp, tc->n, 7); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	rbusError_t ret = rbusEvent_SubscribeExRawData(hnd, sp, tc->n, 7);
	gp(h, sizeof(*h), false); gp(arr, cnt * sizeof(*arr), false); for (char *s : strs) gp(s, strlen(s) + 1, false); for (auto &b : hooked) gp(b.first, b.second, false);
	printf("    ret %d, %zu calls\n", (int)ret, rsx_calls.size()); fflush(stdout);

	/* reference */
	rbusError_t wret = RBUS_ERROR_SUCCESS; std::vector<std::string> want;
	if (tc->nulls == 1 || tc->nulls == 2 || tc->n == 0) wret = RBUS_ERROR_INVALID_INPUT;
	else if (tc->htype) wret = RBUS_ERROR_INVALID_HANDLE;
	else if (tc->n < 0) wret = RBUS_ERROR_INVALID_INPUT;
	else {
		for (int i = 0; i < tc->n; i++) {
			if (tc->nulls == 3 && i == 0) { wret = RBUS_ERROR_INVALID_INPUT; break; }   /* NULL event name: rejected before any subscribe */
			if ((tc->nohandler >> i) & 1) { wret = RBUS_ERROR_INVALID_INPUT; if (i > 0) want.push_back("unsubex:" + std::to_string(i)); break; }
			want.push_back("subscribe:" + names[(size_t)i] + "|7|-" + std::to_string(10 + i) + "," + std::to_string(20 + i) + "|pub" + std::to_string(i & 1) + "|raw1");
			if (tc->sub_rc[i]) { wret = (rbusError_t)tc->sub_rc[i]; if (i > 0) want.push_back("unsubex:" + std::to_string(i)); break; }
			bool wrapper = !((tc->nosub >> i) & 1); std::string topic = "rawdata." + names[(size_t)i]; std::string sid = std::to_string(321 + i);
			if (!wrapper) { wret = RBUS_ERROR_INVALID_INPUT; if (i > 0) want.push_back("unsubex:" + std::to_string(i)); break; }
			if ((tc->priv >> i) & 1) { want.push_back("has:" + topic); if ((tc->haslist >> i) & 1) want.push_back("removelistener:" + topic + "|" + sid); want.push_back("addprivate:" + names[(size_t)i] + "|" + sid + "|cb|sub"); }
			else want.push_back("addlistener:" + topic + "|" + sid + "|cb|sub");
			wret = (rbusError_t)tc->add_rc[i];
		}
	}
	if (tc->spec == 1) { if (ret == RBUS_ERROR_SUCCESS) { snprintf(why, sizeof(why), "returned SUCCESS, expected a failure"); return 0; } return 1; }
	if (tc->spec == 2) { bool has = false; for (auto &c : rsx_calls) if (c.rfind("unsubex:", 0) == 0) has = true; if (!has) { snprintf(why, sizeof(why), "earlier entries not undone: calls \"%.160s\"", join(rsx_calls).c_str()); return 0; } return 1; }
	if (ret != wret) { snprintf(why, sizeof(why), "returned %d, expected %d", (int)ret, (int)wret); return 0; }
	if (rsx_calls != want) { snprintf(why, sizeof(why), "calls \"%.220s\", expected \"%.220s\"", join(rsx_calls).c_str(), join(want).c_str()); return 0; }
	return 1;
}

extern "C" void run_all_tests_rbusEvent_SubscribeExRawData(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("RSX_ONLY");
	for (int i = 0; rsx_suite[i].test_name != NULL; i++) {
		rsx_case_t *test = &rsx_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rbusEvent_SubscribeExRawData: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
