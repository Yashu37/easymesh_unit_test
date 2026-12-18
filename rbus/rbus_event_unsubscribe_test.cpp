/*
 * TEST RUNNER: rbus_event_unsubscribe_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the event name string, the subscription, the subscription wrapper, the stand-in handle and the
 * other items in eventSubs, and - behind the end of the payload message data (poisoned by the stand-in's hook, which lives here) - the unused tail of the msgpack buffer;
 * rawDataTopic[256] is covered by ASan's stack redzones. PASS = the return code, the ordered calls and the eventSubs content / dirty flag equal the CORRECT behaviour built here by
 * an independent reference. crash_* cases ABORT on the original: they run last and unforked (REU_ONLY=<name> runs one case, FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include "rbuscore_message.h"

static char why[500];
static uint8_t *hook_b; static size_t hook_tail;
static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}
static void hook(struct _rbusMessage *m)
{
	uint8_t *b = NULL; uint32_t n = 0; rbusMessage_ToBytes(m, &b, &n);
	size_t tail = n < 8000 ? 8192 - n : 0; if (tail > ROD_GUARD) tail = ROD_GUARD;
	hook_b = b + n; hook_tail = tail; if (tail) __asan_poison_memory_region(b + n, tail);
}
static std::string join(const std::vector<std::string> &v) { std::string s; for (auto &x : v) s += x + ","; return s; }

static int run(const reu_case_t *tc, int fork_it)
{
	std::string ev = tc->evlen ? "Device." + std::string((size_t)tc->evlen - 7, 'e') : std::string("Device.Ev");
	const uint32_t subid = 77;
	reu_calls.clear(); reu_core_rc = tc->core_rc; reu_priv = tc->priv; reu_haslist = tc->haslist;
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD); memset(h, 0, sizeof(*h)); h->componentId = tc->comp;
	if (tc->nulls != 5) rtVector_Create(&h->eventSubs);
	rbusEventSubscription_t *sub = (rbusEventSubscription_t *)calloc(1, sizeof(rbusEventSubscription_t) + ROD_GUARD);
	char *name = tc->nulls == 4 ? NULL : mkstr(ev); sub->eventName = name; sub->interval = tc->interval; sub->duration = tc->duration;
	rbusFilter_t F = NULL;
	if (tc->filter) { rbusValue_t v; rbusValue_Init(&v); rbusValue_SetInt32(v, 5); rbusFilter_InitRelation(&F, RBUS_FILTER_OPERATOR_GREATER_THAN, v); rbusValue_Release(v); sub->filter = F; }
	rbusEventSubscriptionInternal_t *si = (rbusEventSubscriptionInternal_t *)calloc(1, sizeof(*si) + ROD_GUARD); si->sub = sub; si->rawData = tc->raw; si->subscriptionId = subid;
	rbusEventSubscriptionInternal_t *oa = (rbusEventSubscriptionInternal_t *)calloc(1, sizeof(*oa) + ROD_GUARD), *ob = (rbusEventSubscriptionInternal_t *)calloc(1, sizeof(*ob) + ROD_GUARD);
	if (h->eventSubs) { rtVector_PushBack(h->eventSubs, oa); if (tc->insub) rtVector_PushBack(h->eventSubs, si); rtVector_PushBack(h->eventSubs, ob); }
	rbusHandle_t hnd = tc->nulls == 1 ? NULL : (rbusHandle_t)h; rbusEventSubscriptionInternal_t *sip = tc->nulls == 2 ? NULL : si;
	if (tc->nulls == 3) si->sub = NULL;
	gp(h, sizeof(*h), true); gp(sub, sizeof(*sub), true); if (name) gp(name, strlen(name) + 1, true); gp(si, sizeof(*si), true); gp(oa, sizeof(*oa), true); gp(ob, sizeof(*ob), true);
	hook_tail = 0; reu_after_payload = hook;
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { _rbus_event_unsubscribe(hnd, sip); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	rbusError_t ret = _rbus_event_unsubscribe(hnd, sip);
	if (hook_tail) __asan_unpoison_memory_region(hook_b, hook_tail);
	gp(h, sizeof(*h), false); gp(sub, sizeof(*sub), false); if (name) gp(name, strlen(name) + 1, false); gp(si, sizeof(*si), false); gp(oa, sizeof(*oa), false); gp(ob, sizeof(*ob), false);
	printf("    ret %d, %zu calls\n", (int)ret, reu_calls.size()); fflush(stdout);

	/* reference */
	rbusError_t wret = RBUS_ERROR_SUCCESS; std::vector<std::string> want; bool removed = false, dirty = false;
	if (tc->nulls == 1 || tc->nulls == 2 || tc->nulls == 3 || tc->nulls == 5) wret = RBUS_ERROR_INVALID_INPUT;
	else {
		if (tc->raw) {
			if (tc->priv) want.push_back("removeprivate:" + ev + "|" + std::to_string(subid));
			else { std::string topic = "rawdata." + ev; want.push_back("has:" + topic); if (tc->haslist) want.push_back("removelistener:" + topic + "|" + std::to_string(subid)); }
		}
		int rc;
		if (tc->nulls == 4 || ev.size() >= 256) rc = 2;
		else { rc = tc->core_rc; want.push_back("unsub:" + ev + "|" + std::to_string(tc->raw) + "|" + std::to_string(tc->comp) + "," + std::to_string(tc->interval) + "," + std::to_string(tc->duration) + "," + std::to_string(tc->filter ? 1 : 0)); }
		if (rc == 17) { dirty = true; wret = RBUS_ERROR_DESTINATION_NOT_FOUND; } else removed = true;
	}
	size_t wsize = 2 + (tc->insub && !(removed && tc->nulls != 1 && tc->nulls != 2 && tc->nulls != 3 && tc->nulls != 5) ? 1 : 0);
	if (tc->nulls == 5) wsize = 0;
	int ok = 1;
	if (ret != wret) { snprintf(why, sizeof(why), "returned %d, expected %d", (int)ret, (int)wret); ok = 0; }
	else if (reu_calls != want) { snprintf(why, sizeof(why), "calls \"%.200s\", expected \"%.200s\"", join(reu_calls).c_str(), join(want).c_str()); ok = 0; }
	else if (h->eventSubs && rtVector_Size(h->eventSubs) != wsize) { snprintf(why, sizeof(why), "eventSubs has %zu items, expected %zu", (size_t)rtVector_Size(h->eventSubs), wsize); ok = 0; }
	else if (h->eventSubs && (rtVector_At(h->eventSubs, 0) != oa || rtVector_At(h->eventSubs, rtVector_Size(h->eventSubs) - 1) != ob)) { snprintf(why, sizeof(why), "an unrelated subscription was removed"); ok = 0; }
	else if (tc->nulls == 0 || tc->nulls == 4) { if ((si->dirty != 0) != dirty) { snprintf(why, sizeof(why), "dirty flag %d, expected %d", (int)si->dirty, (int)dirty); ok = 0; } }
	return ok;
}

extern "C" void run_all_tests_rbus_event_unsubscribe(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("REU_ONLY");
	for (int i = 0; reu_suite[i].test_name != NULL; i++) {
		reu_case_t *test = &reu_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("_rbus_event_unsubscribe: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
