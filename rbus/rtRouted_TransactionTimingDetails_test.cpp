/*
 * TEST RUNNER: rtRouted_TransactionTimingDetails_test
 *
 * Builds a rtMessageHeader for the row, sets the fake clocks (wall clock and uptime), calls tt_rtRouted_TransactionTimingDetails and compares every logged line with the lines the runner computes itself:
 * its own time-of-day arithmetic (no localtime) for "hh:mm:ss.uuuuuu" from T / 1e9 + (wall - uptime) and (T % 1e9) / 1000, the |T5 - T1| duration with its sign, and the topic strings cut at 256 bytes
 * (strnlen). TZ is forced to UTC so the real rtTime_ToString (localtime) agrees with the model.
 * Poison (here, never in the handler): the header is an exact-size heap object (sizeof(rtMessageHeader) bytes) with ROD_GUARD bytes behind it inside the same chunk, poisoned from the end of the struct while the
 * function runs, so a %s that runs off the end of topic / reply_topic is reported as use-after-poison; time_buff[64] is the function's own stack array (ASan redzones).
 * crash_* rows run LAST and UNFORKED; FORK_CRASH=1 forks them and prints "CRASH CONFIRMED". TT_ONLY=<name> runs one case.
 */
#define MSG_ROUNDTRIP_TIME 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/wait.h>
#include <string>
#include <vector>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include <rtMessageHeader.h>

extern "C" void tt_rtRouted_TransactionTimingDetails(const rtMessageHeader* header_details);

namespace {
char why[600];
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)
const uint64_t NS = 1000000000ULL;

std::string tod(uint64_t t, long long boot)
{
	long long wall = (long long)(t / NS) + boot;
	long long d = ((wall % 86400) + 86400) % 86400;
	char b[64]; snprintf(b, sizeof b, "%02d:%02d:%02d.%06ld", (int)(d / 3600), (int)((d / 60) % 60), (int)(d % 60), (long)((t % NS) / 1000));
	return b;
}
std::string bounded(const char *a, size_t n) { return std::string(a, strnlen(a, n)); }

void setT(rtMessageHeader *h, int tset, long long boot)
{
	switch (tset) {
	case 1: h->T1 = 99990123456789ULL; h->T2 = h->T1 + 1234567ULL; h->T3 = h->T2 + 2000001ULL; h->T4 = h->T3 + 30000000ULL; h->T5 = h->T4 + 4567890ULL; break;
	case 2: h->T1 = h->T2 = h->T3 = h->T4 = h->T5 = 0; break;
	case 3: h->T1 = 90000000000000ULL; h->T2 = 85000000000000ULL; h->T3 = 84000000000001ULL; h->T4 = 82000000000002ULL; h->T5 = 80000000000123ULL; break;
	case 4: h->T1 = h->T2 = h->T3 = h->T4 = h->T5 = 99999999999999ULL; break;
	case 5: h->T1 = h->T2 = h->T3 = h->T4 = h->T5 = UINT64_MAX; break;
	case 6: h->T1 = UINT64_MAX; h->T2 = h->T3 = h->T4 = 50000000000000ULL; h->T5 = 0; break;
	case 7: h->T1 = 1000ULL * NS + 999999999ULL; h->T2 = 1001ULL * NS + 999999999ULL; h->T3 = 1002ULL * NS + 999999999ULL; h->T4 = 1003ULL * NS + 999999999ULL; h->T5 = 1004ULL * NS + 999999999ULL; break;
	case 8: { long long s = ((86399 - (boot % 86400)) % 86400 + 86400) % 86400; h->T1 = (uint64_t)s * NS + 999999999ULL; h->T2 = h->T1 + 2 * NS; h->T3 = h->T2 + 1; h->T4 = h->T3 + 1; h->T5 = h->T4 + 3 * NS; break; }
	}
}

int run(const tt_case_t *tc)
{
	why[0] = 0; int ok = 1;
	setenv("TZ", "UTC", 1); tzset();
	tt_now_sec = tc->clock == 1 ? 1000LL : 1700000000LL; tt_uptime_sec = tc->clock == 2 ? 0LL : 100000LL;
	long long boot = tt_now_sec - tt_uptime_sec;

	size_t sz = sizeof(rtMessageHeader);
	rtMessageHeader *h = (rtMessageHeader *)malloc(sz + ROD_GUARD); memset(h, 0, sz + ROD_GUARD);
	bool whole = tc->topic == 4 || tc->reply == 4;
	if (whole) memset(h, 0x41, sz);                   /* every byte of the header is non-NUL */
	if (!whole) setT(h, tc->tset, boot);
	if (whole) { /* T values stay 0x4141...; a terminated name keeps its NUL */ }
	/* names */
	auto setName = [&](char *dst, int kind, char fill, const char *text) {
		switch (kind) {
		case 0: memset(dst, 0, 256); snprintf(dst, 256, "%s", text); break;
		case 1: memset(dst, 0, 256); break;
		case 2: memset(dst, fill, 255); dst[255] = 0; break;
		case 3: case 4: memset(dst, fill, 256); break;
		}
	};
	setName(h->topic, tc->topic, 'A', "Device.Consumer");
	if (tc->topic != 4) setName(h->reply_topic, tc->reply, 'B', "Device.Provider");   /* topic 4: reply_topic stays 0x41 so the %s of topic runs on to the end of the object */
	if (tc->topic == 3) { h->reply_topic_length = 0x42424242u; if (tc->reply == 0) snprintf(h->reply_topic, 256, "rp"); }   /* text behind topic: the %s runs on into reply_topic_length and reply_topic */
	if (tc->reply == 4 && tc->topic != 4) { h->topic[0] = 'x'; h->topic[1] = 0; }

	std::vector<std::string> want;
	if (!tc->nullhdr) {
		const std::string bar(71, '=');
		want.push_back(bar);
		want.push_back("Consumer : " + bounded(h->topic, 256));
		want.push_back("Provider : " + bounded(h->reply_topic, 256));
		const char *lbl[5] = { "Time at which consumer sends the request to daemon     : ", "Time at which daemon receives the message from consumer: ", "Time at which daemon writes to provider socket         : ",
			"Time at which provider sends back the response         : ", "Time at which daemon received the response             : " };
		uint64_t T[5] = { h->T1, h->T2, h->T3, h->T4, h->T5 };
		for (int i = 0; i < 5; i++) want.push_back(std::string(lbl[i]) + tod(T[i], boot));
		bool neg = h->T5 < h->T1; uint64_t d = neg ? h->T1 - h->T5 : h->T5 - h->T1;
		char b[100]; snprintf(b, sizeof b, "Total duration           : %s%llu.%09llu seconds", neg ? "-" : "", (unsigned long long)(d / NS), (unsigned long long)(d % NS));
		want.push_back(b); want.push_back(bar);
	}
	tt_lines.clear();

	__asan_poison_memory_region((char *)h + sz, ROD_GUARD);
	tt_rtRouted_TransactionTimingDetails(tc->nullhdr ? NULL : h);
	__asan_unpoison_memory_region((char *)h + sz, ROD_GUARD);

	CHECK(tt_lines.size() == want.size(), (std::string("logged ") + std::to_string(tt_lines.size()) + " lines, expected " + std::to_string(want.size())).c_str());
	for (size_t i = 0; i < want.size() && i < tt_lines.size(); i++)
		CHECK(tt_lines[i] == want[i], ("line " + std::to_string(i) + " differs: got '" + tt_lines[i].substr(0, 100) + "' expected '" + want[i].substr(0, 100) + "'").c_str());
	if (tt_lines.size() > 6) printf("    lines=%zu  T1 line: %s | total: %s\n", tt_lines.size(), tt_lines[3].c_str() + 58, tt_lines[8].c_str() + 27); else printf("    lines=%zu\n", tt_lines.size());
	fflush(stdout);
	free(h);
	return ok;
}
}

extern "C" void run_all_tests_rtRouted_TransactionTimingDetails(void)
{
	int pass = 0, fail = 0, confirmed = 0;
	const char *only = getenv("TT_ONLY");
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	for (int i = 0; tt_suite[i].test_name != NULL; i++) {
		tt_case_t *test = &tt_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		bool isCrash = strncmp(test->test_name, "crash_", 6) == 0;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		if (isCrash && fork_crash) {
			pid_t pid = fork();
			if (pid == 0) { int ok = run(test); _exit(ok ? 0 : 3); }
			int st = 0; waitpid(pid, &st, 0);
			if (WIFSIGNALED(st) || (WIFEXITED(st) && WEXITSTATUS(st) != 0 && WEXITSTATUS(st) != 3)) { confirmed++; fail++; printf("===== %s: CRASH CONFIRMED (child status %d) =====\n", test->test_name, WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st)); }
			else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
			else { fail++; printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name); }
			continue;
		}
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rtRouted_TransactionTimingDetails: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, confirmed);
}
