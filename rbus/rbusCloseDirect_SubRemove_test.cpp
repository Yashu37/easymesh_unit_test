/*
 * TEST RUNNER: rbusCloseDirect_SubRemove_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the eventName string, behind every subscription name string, behind every
 * rbusEventSubscription_t / rbusEventSubscriptionInternal_t heap object and behind the stand-in handle (all exact size), so a read past any of them (strcmp past a
 * name, a field past an object) is reported by ASan as use-after-poison; the handler's rawDataTopic[256] stack array is covered by ASan's stack redzones and the
 * stand-in library calls copy the topic with std::string(topic), which reads up to its terminator. PASS = the recorded library calls (op, topic, id, userData) and the
 * return value equal the CORRECT behaviour in the construct file. crash_* cases ABORT on the original: they run last and unforked (RCD_ONLY=<name> runs one case,
 * FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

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
	rbusHandle_t handle; struct _rbusHandle *h; char *evname; rtVector vec;
	std::vector<void *> mem; std::vector<size_t> sz; std::vector<rbusEventSubscription_t *> subs;
};

static int run(const rcd_case_t *tc, int fork_it)
{
	built b; memset(&b.handle, 0, sizeof(b.handle));
	size_t n = (size_t)tc->nlen;
	b.h = (struct _rbusHandle *)malloc(sizeof(struct _rbusHandle) + ROD_GUARD); b.h->m_connection = (void *)0x1; b.h->m_connectionParent = (void *)0x2;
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
	rcd_calls.clear(); rcd_rm_rc = tc->rm_rc; rcd_add_rc = tc->add_rc;
	rtVector vec = tc->kind == 2 ? NULL : b.vec;
	const char *name = tc->kind == 1 ? NULL : b.evname;
	rbusHandle_t hnd = tc->kind == 3 ? NULL : (rbusHandle_t)b.h;
	/* poison every guard */
	gp(b.h, sizeof(struct _rbusHandle), true); gp(b.evname, n + 1, true);
	for (size_t i = 0; i < rtVector_Size(b.vec); i++) {
		rbusEventSubscriptionInternal_t *si = (rbusEventSubscriptionInternal_t *)rtVector_At(b.vec, i);
		if (!si) continue;
		gp(si, sizeof(*si), true);
		if (si->sub) { gp(si->sub, sizeof(*si->sub), true); if (si->sub->eventName) gp(si->sub->eventName, n + 1, true); }
	}
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { rbusCloseDirect_SubRemove(hnd, vec, name); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	rbusError_t ret = rbusCloseDirect_SubRemove(hnd, vec, name);
	gp(b.h, sizeof(struct _rbusHandle), false); gp(b.evname, n + 1, false);
	for (size_t i = 0; i < rtVector_Size(b.vec); i++) {
		rbusEventSubscriptionInternal_t *si = (rbusEventSubscriptionInternal_t *)rtVector_At(b.vec, i);
		if (!si) continue;
		gp(si, sizeof(*si), false);
		if (si->sub) { gp(si->sub, sizeof(*si->sub), false); if (si->sub->eventName) gp(si->sub->eventName, n + 1, false); }
	}
	printf("    returned %d, %zu library calls\n", (int)ret, rcd_calls.size()); fflush(stdout);

	/* reference */
	std::vector<rcd_call_t> want; int adds = 0;
	if (tc->kind == 1 || tc->kind == 3) {
		if (ret != RBUS_ERROR_INVALID_INPUT || !rcd_calls.empty()) { snprintf(why, sizeof(why), "returned %d with %zu calls, expected INVALID_INPUT and none", (int)ret, rcd_calls.size()); return 0; }
		return 1;
	}
	if (tc->kind != 2) {
		for (int i = 0; i < 3; i++) {
			const rod_entry_t &e = tc->e[i];
			if (e.kind != 1 || !e.raw) continue;
			want.push_back({'R', cut(nm), e.id, NULL, adds ? (void *)0x2 : (void *)0x1});
			want.push_back({'A', cut("rawdata." + nm), e.id, subs[i], (void *)0x2});
			adds++;
		}
	}
	rbusError_t want_ret = adds ? (rbusError_t)tc->add_rc : RBUS_ERROR_SUCCESS;
	if (rcd_calls.size() != want.size()) { snprintf(why, sizeof(why), "%zu library calls, expected %zu", rcd_calls.size(), want.size()); return 0; }
	for (size_t i = 0; i < want.size(); i++) {
		const rcd_call_t &a = rcd_calls[i], &w = want[i];
		if (a.op != w.op || a.topic != w.topic || a.id != w.id || a.user != w.user || a.conn != w.conn) { snprintf(why, sizeof(why), "call %zu: %c \"%.40s\" id %u conn %p, expected %c \"%.40s\" id %u conn %p", i, a.op, a.topic.c_str(), a.id, a.conn, w.op, w.topic.c_str(), w.id, w.conn); return 0; }
	}
	if (ret != want_ret) { snprintf(why, sizeof(why), "returned %d, expected %d", (int)ret, (int)want_ret); return 0; }
	if (b.h->m_connection != (adds ? (void *)0x2 : (void *)0x1)) { snprintf(why, sizeof(why), "handle->m_connection is %p after the call", b.h->m_connection); return 0; }
	return 1;
}

extern "C" void run_all_tests_rbusCloseDirect_SubRemove(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("RCD_ONLY");
	for (int i = 0; rbusCloseDirect_SubRemove_suite[i].test_name != NULL; i++) {
		rcd_case_t *test = &rbusCloseDirect_SubRemove_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rbusCloseDirect_SubRemove: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
