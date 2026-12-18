/*
 * TEST RUNNER: rbusOpenDirect_SubAdd_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the eventName string, behind every subscription name string, behind every
 * rbusEventSubscription_t / rbusEventSubscriptionInternal_t heap object and behind the stand-in handle (all exact size), so a read past any of them (strcmp past a
 * name, a field past an object) is reported by ASan as use-after-poison; the handler's rawDataTopic[256] stack array is covered by ASan's stack redzones and the
 * stand-in library calls copy the topic with std::string(topic), which reads up to its terminator. PASS = the recorded library calls (op, topic, id, userData) and the
 * return value equal the CORRECT behaviour in the construct file. crash_* cases ABORT on the original: they run last and unforked (ROD_ONLY=<name> runs one case,
 * FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "rbusOpenDirect_SubAdd.h"

static char why[300];

static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const char *s, size_t n, char fill)    /* exact size string of n chars (first char s[0]) + guard */
{
	char *p = (char *)malloc(n + 1 + ROD_GUARD);
	memset(p, 0x5A, n + 1 + ROD_GUARD);
	memset(p, fill, n); p[0] = s[0]; p[n] = 0;
	return p;
}
static std::string cut(const std::string &s) { return s.size() > 255 ? s.substr(0, 255) : s; }

struct built {
	rbusHandle_t handle; rod_handle *h; char *evname; rtVector vec;
	std::vector<void *> mem; std::vector<size_t> sz; std::vector<rbusEventSubscription_t *> subs;
};

static int run(const rod_case_t *tc, int fork_it)
{
	built b; memset(&b.handle, 0, sizeof(b.handle));
	size_t n = (size_t)tc->nlen;
	b.h = (rod_handle *)malloc(sizeof(rod_handle) + ROD_GUARD); b.h->messageCallbacks = NULL;
	b.evname = mkstr("E", n, 'a');
	rtVector_Create(&b.vec);
	std::string nm(b.evname);
	std::vector<rbusEventSubscription_t *> subs(3, NULL);
	for (int i = 0; i < 3; i++) {
		const rod_entry_t &e = tc->e[i];
		if (e.kind == 0) continue;
		if (e.kind == 5) { rtVector_PushBack(b.vec, NULL); continue; }
		rbusEventSubscriptionInternal_t *si = (rbusEventSubscriptionInternal_t *)malloc(sizeof(*si) + ROD_GUARD);
		memset(si, 0, sizeof(*si)); si->rawData = e.raw != 0; si->subscriptionId = e.id;
		if (e.kind != 3) {
			rbusEventSubscription_t *sub = (rbusEventSubscription_t *)malloc(sizeof(*sub) + ROD_GUARD);
			memset(sub, 0, sizeof(*sub));
			sub->eventName = e.kind == 4 ? NULL : (e.kind == 1 ? mkstr("E", n, 'a') : mkstr("Z", n, 'b'));
			si->sub = sub; subs[i] = sub;
		}
		rtVector_PushBack(b.vec, si);
	}
	rod_calls.clear(); rod_has = tc->has; rod_rm_rc = tc->rm_rc; rod_add_rc = tc->add_rc;
	rtVector vec = tc->kind == 2 ? NULL : b.vec;
	const char *name = tc->kind == 1 ? NULL : b.evname;
	rbusHandle_t hnd = tc->kind == 3 ? NULL : (rbusHandle_t)b.h;
	/* poison every guard */
	gp(b.h, sizeof(rod_handle), true); gp(b.evname, n + 1, true);
	for (size_t i = 0; i < rtVector_Size(b.vec); i++) {
		rbusEventSubscriptionInternal_t *si = (rbusEventSubscriptionInternal_t *)rtVector_At(b.vec, i);
		if (!si) continue;
		gp(si, sizeof(*si), true);
		if (si->sub) { gp(si->sub, sizeof(*si->sub), true); if (si->sub->eventName) gp(si->sub->eventName, n + 1, true); }
	}
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { rbusOpenDirect_SubAdd(hnd, vec, name); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	rbusError_t ret = rbusOpenDirect_SubAdd(hnd, vec, name);
	gp(b.h, sizeof(rod_handle), false); gp(b.evname, n + 1, false);
	for (size_t i = 0; i < rtVector_Size(b.vec); i++) {
		rbusEventSubscriptionInternal_t *si = (rbusEventSubscriptionInternal_t *)rtVector_At(b.vec, i);
		if (!si) continue;
		gp(si, sizeof(*si), false);
		if (si->sub) { gp(si->sub, sizeof(*si->sub), false); if (si->sub->eventName) gp(si->sub->eventName, n + 1, false); }
	}
	printf("    returned %d, %zu library calls\n", (int)ret, rod_calls.size()); fflush(stdout);

	/* reference */
	std::vector<rod_call_t> want; int adds = 0;
	if (tc->kind == 1 || tc->kind == 3) {
		if (ret != RBUS_ERROR_INVALID_INPUT || !rod_calls.empty()) { snprintf(why, sizeof(why), "returned %d with %zu calls, expected INVALID_INPUT and none", (int)ret, rod_calls.size()); return 0; }
		return 1;
	}
	if (tc->kind != 2) {
		for (int i = 0; i < 3; i++) {
			const rod_entry_t &e = tc->e[i];
			if (e.kind != 1) continue;
			std::string t1 = e.raw ? "rawdata." + nm : std::to_string((int)e.id) + "." + nm;   /* "%d" like every call site in rbus.c / rbus_message.c */
			want.push_back({'H', cut(t1), 0, NULL});
			if (tc->has) want.push_back({'R', cut(t1), e.id, NULL});
			if (e.raw) { want.push_back({'A', cut(nm), e.id, subs[i]}); adds++; }
		}
	}
	rbusError_t want_ret = adds ? (rbusError_t)tc->add_rc : RBUS_ERROR_SUCCESS;
	if (rod_calls.size() != want.size()) { snprintf(why, sizeof(why), "%zu library calls, expected %zu", rod_calls.size(), want.size()); return 0; }
	for (size_t i = 0; i < want.size(); i++) {
		const rod_call_t &a = rod_calls[i], &w = want[i];
		if (a.op != w.op || a.topic != w.topic || a.id != w.id || a.user != w.user) { snprintf(why, sizeof(why), "call %zu: %c \"%.40s\" id %u, expected %c \"%.40s\" id %u", i, a.op, a.topic.c_str(), a.id, w.op, w.topic.c_str(), w.id); return 0; }
	}
	if (ret != want_ret) { snprintf(why, sizeof(why), "returned %d, expected %d", (int)ret, (int)want_ret); return 0; }
	return 1;
}

extern "C" void run_all_tests_rbusOpenDirect_SubAdd(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("ROD_ONLY");
	for (int i = 0; rbusOpenDirect_SubAdd_suite[i].test_name != NULL; i++) {
		rod_case_t *test = &rbusOpenDirect_SubAdd_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rbusOpenDirect_SubAdd: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
