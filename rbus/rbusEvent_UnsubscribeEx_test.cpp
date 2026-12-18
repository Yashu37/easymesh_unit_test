/*
 * TEST RUNNER: rbusEvent_UnsubscribeEx_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the subscription array, every event name string, the stand-in handle, and behind every stored
 * wrapper, subscription and event name in eventSubs; topic[256] is covered by ASan's stack redzones. PASS = the return code and the ordered calls equal the CORRECT behaviour built
 * here by an independent reference (spec_* rows check the single property named in the constructor). crash_* cases ABORT on the original: they run last and unforked
 * (RUS_ONLY=<name> runs one case, FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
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
static std::string join(const std::vector<std::string> &v) { std::string s; for (auto &x : v) s += x + ","; return s; }

static int run(const rus_case_t *tc, int fork_it)
{
	std::vector<std::string> names;
	for (int i = 0; i < 3; i++) names.push_back(i == 0 && tc->evlen ? "Device." + std::string((size_t)tc->evlen - 7, 'e') : "Device.Ev" + std::to_string(i));
	rus_calls.clear(); rus_has = tc->has; rus_rm_rc = tc->rm_rc; rus_async_rc = tc->async_rc; for (int i = 0; i < 3; i++) rus_unsub_rc[i] = tc->unsub_rc[i];
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD); memset(h, 0, sizeof(*h)); h->m_handleType = tc->htype ? 0xE0E0 : 0xD0D0;
	rtVector_Create(&h->eventSubs); pthread_mutex_init(&h->handle_eventSubsMutex, NULL);
	std::vector<std::pair<void *, size_t> > poisoned;
	for (int i = 0; i < 3; i++) {
		if (!tc->stored[i]) continue;
		rbusEventSubscription_t *sub = (rbusEventSubscription_t *)calloc(1, sizeof(*sub) + ROD_GUARD);
		sub->eventName = tc->stored[i] == 4 ? NULL : mkstr(tc->stored[i] == 2 ? "Device.Other" + std::to_string(i) : names[(size_t)i]);
		sub->interval = 10 + (uint32_t)i; sub->duration = 20 + (uint32_t)i;
		rbusEventSubscriptionInternal_t *si = (rbusEventSubscriptionInternal_t *)calloc(1, sizeof(*si) + ROD_GUARD); si->sub = sub; si->subscriptionId = 500 + (uint32_t)i;
		rtVector_PushBack(h->eventSubs, si);
		poisoned.push_back({si, sizeof(*si)}); poisoned.push_back({sub, sizeof(*sub)}); if (sub->eventName) poisoned.push_back({(void *)sub->eventName, strlen(sub->eventName) + 1});
	}
	size_t cnt = tc->n > 0 ? (size_t)tc->n : 1; if (cnt > 3) cnt = 3;
	rbusEventSubscription_t *arr = (rbusEventSubscription_t *)calloc(cnt, sizeof(*arr)); arr = (rbusEventSubscription_t *)realloc(arr, cnt * sizeof(*arr) + ROD_GUARD);
	std::vector<char *> strs;
	for (size_t i = 0; i < cnt; i++) {
		memset(&arr[i], 0, sizeof(arr[i]));
		char *nm = (tc->nulls == 3 && i == 0) ? NULL : mkstr(names[i]); if (nm) strs.push_back(nm);
		arr[i].eventName = nm; arr[i].interval = 10 + (uint32_t)i; arr[i].duration = 20 + (uint32_t)i;
	}
	rbusHandle_t hnd = tc->nulls == 1 ? NULL : (rbusHandle_t)h; rbusEventSubscription_t *sp = tc->nulls == 2 ? NULL : arr;
	gp(h, sizeof(*h), true); gp(arr, cnt * sizeof(*arr), true); for (char *s : strs) gp(s, strlen(s) + 1, true); for (auto &b : poisoned) gp(b.first, b.second, true);
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { rbusEvent_UnsubscribeEx(hnd, sp, tc->n); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	rbusError_t ret = rbusEvent_UnsubscribeEx(hnd, sp, tc->n);
	gp(h, sizeof(*h), false); gp(arr, cnt * sizeof(*arr), false); for (char *s : strs) gp(s, strlen(s) + 1, false); for (auto &b : poisoned) gp(b.first, b.second, false);
	printf("    ret %d, %zu calls\n", (int)ret, rus_calls.size()); fflush(stdout);

	/* reference */
	rbusError_t wret = RBUS_ERROR_SUCCESS; std::vector<std::string> want;
	if (tc->nulls == 1 || tc->nulls == 2 || tc->n == 0) wret = RBUS_ERROR_INVALID_INPUT;
	else if (tc->htype) wret = RBUS_ERROR_INVALID_HANDLE;
	else if (tc->n < 0) wret = RBUS_ERROR_INVALID_INPUT;
	else {
		for (int i = 0; i < tc->n; i++) {
			if (tc->nulls == 3 && i == 0) { wret = RBUS_ERROR_INVALID_INPUT; continue; }   /* NULL event name: rejected, no lookup */
			if (tc->stored[i] == 1) {
				std::string topic = std::to_string(500 + i) + "." + names[(size_t)i];
				want.push_back("has:" + topic); if ((tc->has >> i) & 1) want.push_back("removelistener:" + topic + "|" + std::to_string(500 + i));
				want.push_back("unsub:" + std::to_string(500 + i));
				wret = (rbusError_t)tc->unsub_rc[i];
				if (wret != RBUS_ERROR_DESTINATION_NOT_FOUND) want.push_back("free:" + names[(size_t)i]); else wret = RBUS_ERROR_SUCCESS;
			} else { want.push_back("async:" + names[(size_t)i]); wret = (rbusError_t)tc->async_rc; }
		}
	}
	if (tc->spec == 1) { if (ret == RBUS_ERROR_SUCCESS) { snprintf(why, sizeof(why), "returned SUCCESS, expected a failure"); return 0; } return 1; }
	if (ret != wret) { snprintf(why, sizeof(why), "returned %d, expected %d", (int)ret, (int)wret); return 0; }
	if (rus_calls != want) { snprintf(why, sizeof(why), "calls \"%.220s\", expected \"%.220s\"", join(rus_calls).c_str(), join(want).c_str()); return 0; }
	return 1;
}

extern "C" void run_all_tests_rbusEvent_UnsubscribeEx(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("RUS_ONLY");
	for (int i = 0; rus_suite[i].test_name != NULL; i++) {
		rus_case_t *test = &rus_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rbusEvent_UnsubscribeEx: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
