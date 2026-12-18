/*
 * TEST RUNNER: subscribe_rawdata_handler_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the msg struct, the topic string, the raw data buffer, the stand-in handle, the user's
 * subscription and its event name, the subscription in eventSubs (wrapper, subscription, event name) and the other items in eventSubs; rawDataTopic[256] is covered by ASan's
 * stack redzones. PASS = the ordered calls and the eventSubs content equal the CORRECT behaviour built here by an independent reference. crash_* cases ABORT on the original: they
 * run last and unforked (REH_ONLY=<name> runs one case, FORK_CRASH=1 forks each crash case).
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
static rbusEventSubscriptionInternal_t *mksub(const std::string &ev, int interval, bool dirty)
{
	rbusEventSubscription_t *sub = (rbusEventSubscription_t *)calloc(1, sizeof(*sub) + ROD_GUARD);
	sub->eventName = mkstr(ev); sub->interval = interval; sub->duration = 6;
	rbusEventSubscriptionInternal_t *si = (rbusEventSubscriptionInternal_t *)calloc(1, sizeof(*si) + ROD_GUARD);
	si->sub = sub; si->rawData = true; si->dirty = dirty; si->subscriptionId = 88;
	return si;
}

static int run(const reh_case_t *tc, int fork_it)
{
	std::string ev = tc->evlen ? "Device." + std::string((size_t)tc->evlen - 7, 'e') : std::string("Device.Ev");
	std::string topic = "rawdata." + ev;
	reh_calls.clear(); reh_unsub_rc = tc->unsub_rc ? RBUS_ERROR_DESTINATION_NOT_FOUND : 0; reh_haslist = tc->haslist;
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD); memset(h, 0, sizeof(*h));
	if (tc->nulls != 4) rtVector_Create(&h->eventSubs);
	pthread_mutex_init(&h->handle_eventSubsMutex, NULL);
	rbusEventSubscriptionInternal_t *oa = mksub("Device.Other", 99, false), *si = NULL, *ob = mksub("Device.Other2", 98, false);
	if (h->eventSubs) {
		rtVector_PushBack(h->eventSubs, oa);
		if (tc->insub) { si = mksub(ev, 5, tc->dirty); rtVector_PushBack(h->eventSubs, si); }
		if (tc->match_other) { rbusEventSubscriptionInternal_t *mo = mksub(ev, 77, true); rtVector_PushBack(h->eventSubs, mo); }
		rtVector_PushBack(h->eventSubs, ob);
	}
	rbusEventSubscription_t *ptmp = (rbusEventSubscription_t *)calloc(1, sizeof(*ptmp) + ROD_GUARD);
	char *pname = tc->nulls == 5 ? NULL : mkstr(ev); ptmp->eventName = pname; ptmp->interval = 5; ptmp->duration = 6; ptmp->handler = tc->handler ? (void *)reh_handler : NULL;
	std::string payload; for (int i = 0; i < tc->len; i++) payload += (char)('A' + i % 26);
	uint8_t *data = (uint8_t *)malloc((size_t)tc->len + ROD_GUARD + 1); memcpy(data, payload.data(), (size_t)tc->len);
	char *tp = mkstr(topic);
	rbusMessage_t *msg = (rbusMessage_t *)malloc(sizeof(*msg) + ROD_GUARD); msg->topic = tp; msg->data = data; msg->length = tc->len;
	rbusHandle_t hnd = tc->nulls == 3 ? NULL : (rbusHandle_t)h; rbusMessage_t *mp = tc->nulls == 2 ? NULL : msg; void *ud = tc->nulls == 1 ? NULL : (void *)ptmp;
	std::vector<void *> blocks; std::vector<size_t> sizes;
	auto pz = [&](bool on) {
		gp(h, sizeof(*h), on); gp(ptmp, sizeof(*ptmp), on); if (pname) gp(pname, strlen(pname) + 1, on); gp(msg, sizeof(*msg), on); gp(tp, strlen(tp) + 1, on); gp(data, (size_t)tc->len, on);
		if (h->eventSubs) for (size_t i = 0; i < rtVector_Size(h->eventSubs); i++) { rbusEventSubscriptionInternal_t *x = (rbusEventSubscriptionInternal_t *)rtVector_At(h->eventSubs, i); gp(x, sizeof(*x), on); gp(x->sub, sizeof(*x->sub), on); gp(x->sub->eventName, strlen(x->sub->eventName) + 1, on); } };
	pz(true);
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { _subscribe_rawdata_handler(hnd, mp, ud); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	size_t before = h->eventSubs ? rtVector_Size(h->eventSubs) : 0;
	/* the vector may lose and free the subscription during the call: remember what to unpoison */
	_subscribe_rawdata_handler(hnd, mp, ud);
	gp(h, sizeof(*h), false); gp(ptmp, sizeof(*ptmp), false); if (pname) gp(pname, strlen(pname) + 1, false); gp(msg, sizeof(*msg), false); gp(tp, strlen(tp) + 1, false); gp(data, (size_t)tc->len, false);
	if (h->eventSubs) for (size_t i = 0; i < rtVector_Size(h->eventSubs); i++) { rbusEventSubscriptionInternal_t *x = (rbusEventSubscriptionInternal_t *)rtVector_At(h->eventSubs, i); gp(x, sizeof(*x), false); gp(x->sub, sizeof(*x->sub), false); gp(x->sub->eventName, strlen(x->sub->eventName) + 1, false); }
	printf("    %zu calls, eventSubs %zu -> %zu\n", reh_calls.size(), before, h->eventSubs ? (size_t)rtVector_Size(h->eventSubs) : 0); fflush(stdout);

	/* reference */
	std::vector<std::string> want; bool removed = false;
	if (tc->nulls == 2 || tc->nulls == 3 || tc->nulls == 1) { }
	else {
		bool found = tc->insub && tc->nulls != 4 && tc->nulls != 5; bool deliver = true;
		if (found && tc->dirty) {
			want.push_back("unsub:" + ev);
			if (!tc->unsub_rc) {
				want.push_back("has:" + topic); if (tc->haslist) want.push_back("removelistener:" + topic + "|88");
				want.push_back("free:" + ev); removed = true; deliver = false;
			}
		}
		if (deliver && tc->handler) want.push_back("handler:" + topic + "|" + std::to_string(tc->len) + "|" + payload.substr(0, 64) + "|" + (tc->nulls == 5 ? std::string() : ev));
	}
	if (tc->nulls == 5) { for (auto &w : want) if (w.rfind("handler:", 0) == 0) w = "handler:" + topic + "|" + std::to_string(tc->len) + "|" + payload.substr(0, 64) + "|(null)"; }
	if (reh_calls != want) { snprintf(why, sizeof(why), "calls \"%.220s\", expected \"%.220s\"", join(reh_calls).c_str(), join(want).c_str()); return 0; }
	size_t wsize = h->eventSubs ? before - (removed ? 1 : 0) : 0;
	if (h->eventSubs && rtVector_Size(h->eventSubs) != wsize) { snprintf(why, sizeof(why), "eventSubs has %zu items, expected %zu", (size_t)rtVector_Size(h->eventSubs), wsize); return 0; }
	return 1;
}

extern "C" void run_all_tests_subscribe_rawdata_handler(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("REH_ONLY");
	for (int i = 0; reh_suite[i].test_name != NULL; i++) {
		reh_case_t *test = &reh_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("_subscribe_rawdata_handler: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
