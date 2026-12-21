/*
 * TEST RUNNER: rbusAsyncSubscribeRetrier_DetermineNextSendTime_test
 *
 * The retrier queue (the real rtList) is filled here with AsyncSubscription_t objects. Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind every
 * AsyncSubscription_t (allocated with the guard inside the same chunk, so the poison cannot reach another object) and behind the exact-size rtTime_t the result is written to. tbuff[200] is
 * covered by ASan's stack redzone.
 * PASS = the return value and nextSendTime equal the CORRECT result computed here in 128-bit nanoseconds, independently of rtTime_Compare. crash_* cases ABORT on the original:
 * they run last and unforked (DN_ONLY=<name> runs one case, FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <time.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

namespace {
char why[600];
void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
typedef __int128 i128;
i128 ns(const timespec &t) { return (i128)t.tv_sec * 1000000000 + t.tv_nsec; }

int run(const dnst_case_t *tc, int fork_it)
{
	rtList *items = harness_retrier_items();
	if (*items) rtList_Destroy(*items, NULL);
	rtList_Create(items);
	std::vector<AsyncSubscription_t *> made; std::vector<timespec> times; bool hasNull = false;
	timespec base; clock_gettime(CLOCK_MONOTONIC, &base);
	for (int i = 0; i < tc->nitems; i++) {
		const dnst_item_t &c = tc->item[i];
		if (c.kind == 3) { rtList_PushBack(*items, NULL, NULL); hasNull = true; continue; }
		AsyncSubscription_t *s = (AsyncSubscription_t *)malloc(sizeof(*s) + ROD_GUARD); memset(s, 0, sizeof(*s) + ROD_GUARD);
		timespec t;
		switch (c.kind) {
		case 1: t.tv_sec = INT64_MAX; t.tv_nsec = 0; break;
		case 2: t.tv_sec = INT64_MIN; t.tv_nsec = 0; break;
		case 6: t.tv_sec = 0; t.tv_nsec = 0; break;
		case 7: t.tv_sec = 253402300799LL; t.tv_nsec = 0; break;
		default: { long long ms = c.off_ms; t.tv_sec = base.tv_sec + ms / 1000; t.tv_nsec = base.tv_nsec + (ms % 1000) * 1000000; if (t.tv_nsec >= 1000000000) { t.tv_sec++; t.tv_nsec -= 1000000000; } if (t.tv_nsec < 0) { t.tv_sec--; t.tv_nsec += 1000000000; } }
		}
		s->nextRetryTime = t; times.push_back(t); made.push_back(s);
		rtList_PushBack(*items, s, NULL);
		gp(s, sizeof(*s), true);
	}
	rtTime_t *out = (rtTime_t *)malloc(sizeof(rtTime_t) + ROD_GUARD); memset(out, 0, sizeof(rtTime_t) + ROD_GUARD);
	gp(out, sizeof(rtTime_t), true);
	rtTime_t *arg = tc->null_out ? NULL : out;
	auto cleanup = [&]() {
		for (auto s : made) gp(s, sizeof(*s), false);
		gp(out, sizeof(rtTime_t), false);
		rtList_Destroy(*items, NULL); *items = NULL;
		for (auto s : made) free(s); free(out);
	};
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { rbusAsyncSubscribeRetrier_DetermineNextSendTime(arg); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		cleanup(); return aborted;
	}
	timespec before, after; clock_gettime(CLOCK_MONOTONIC, &before);
	int r = rbusAsyncSubscribeRetrier_DetermineNextSendTime(arg);
	clock_gettime(CLOCK_MONOTONIC, &after);
	gp(out, sizeof(rtTime_t), false); for (auto s : made) gp(s, sizeof(*s), false);

	why[0] = 0; int ok = 1;
	if (tc->null_out) { if (r != 0) { snprintf(why, sizeof(why), "returned %d for a NULL nextSendTime, expected 0", r); ok = 0; } cleanup(); return ok; }
	(void)hasNull;
	timespec lim_lo = before, lim_hi = after; lim_lo.tv_sec += 61; lim_hi.tv_sec += 61;
	i128 limLo = ns(lim_lo), limHi = ns(lim_hi);
	bool empty = tc->nitems == 0;
	i128 mn = 0; bool have = false;
	for (auto &t : times) { i128 v = ns(t); if (!have || v < mn) { mn = v; have = true; } }
	i128 got = ns(*out);
	if (empty) {
		if (r != 0) { snprintf(why, sizeof(why), "returned %d for an empty queue, expected 0", r); ok = 0; }
		else if (got < limLo || got > limHi) { snprintf(why, sizeof(why), "nextSendTime is not now + 61 s for an empty queue"); ok = 0; }
	} else {
		bool itemWins = have && mn < limLo;
		if (itemWins) { if (got != mn) { snprintf(why, sizeof(why), "nextSendTime is not the earliest item time"); ok = 0; } }
		else if (got < limLo || got > limHi) { snprintf(why, sizeof(why), "nextSendTime is not now + 61 s"); ok = 0; }
		int wantR = (have && mn <= ns(before)) ? 1 : 0;
		if (ok && r != wantR) { snprintf(why, sizeof(why), "returned %d, expected %d", r, wantR); ok = 0; }
	}
	printf("    returned %d, nextSendTime offset %lld ms\n", r, (long long)((got - ns(before)) / 1000000)); fflush(stdout);
	cleanup();
	return ok;
}
}

extern "C" void run_all_tests_rbusAsyncSubscribeRetrier_DetermineNextSendTime(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("DN_ONLY");
	for (int i = 0; dnst_suite[i].test_name != NULL; i++) {
		dnst_case_t *test = &dnst_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rbusAsyncSubscribeRetrier_DetermineNextSendTime: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
