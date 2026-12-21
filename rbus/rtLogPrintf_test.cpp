/*
 * TEST RUNNER: rtLogPrintf_test
 *
 * Calls lp_rtLogPrintf with a log handler (scenario 1) or with the stdout path captured through a temp file (scenario 2) and compares what was delivered with an independent reference.
 * Poison (here, never in the handler): ROD_GUARD bytes behind every exact-size runner object the function reads - the module string, the file string, the format string and each text
 * argument (the guard lies inside the same chunk, poisoned from the NUL on) - so a read past a terminator (an unterminated copy, a %s that runs on) is reported as use-after-poison.
 * The function's own buff[1024] is covered by ASan's stack redzone and the vsnprintf interceptor (a size bigger than 1024 is reported as stack-buffer-overflow).
 * crash_* rows run LAST and UNFORKED; FORK_CRASH=1 forks them and prints "CRASH CONFIRMED". LP_ONLY=<name> runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <string>
#include <sanitizer/asan_interface.h>
#include "common.h"

namespace {
char why[500];
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)
struct Cap { int calls; int level; int line; int tid; char file[8]; char msg[1100]; size_t msglen; bool terminated; } cap;
void handler(rtLogLevel level, const char* file, int line, int threadId, char* message)
{
	cap.calls++; cap.level = (int)level; cap.line = line; cap.tid = threadId; snprintf(cap.file, sizeof cap.file, "%s", file);
	size_t n = 0; while (n < 1030 && message[n]) n++;            /* reads inside buff[1024] only (ASan checks the bound) */
	cap.terminated = n < 1024; cap.msglen = n; memcpy(cap.msg, message, n < 1099 ? n : 1099); cap.msg[n < 1099 ? n : 1099] = 0;
}
char *guarded(const std::string &s) { char *p = (char *)malloc(s.size() + 1 + ROD_GUARD); memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1); __asan_poison_memory_region(p + s.size() + 1, ROD_GUARD); return p; }
void unguard(char *p, size_t n) { if (p) { __asan_unpoison_memory_region(p + n + 1, ROD_GUARD); free(p); } }
std::string text(size_t n, int seed = 0) { std::string s(n, 'a'); for (size_t i = 0; i < n; i++) s[i] = (char)('a' + (i + seed) % 26); return s; }

int run(const lp_case_t *tc)
{
	why[0] = 0; int ok = 1; memset(&cap, 0, sizeof cap);
	std::string mod = tc->modk == 0 ? "mod" : tc->modk == 2 ? text(300, 5) : "";
	std::string file = tc->filek == 0 ? "/a/b/file.c" : tc->filek == 2 ? "nodir.c" : tc->filek == 3 ? "dir/" : "";
	char *m = tc->modk == 1 ? NULL : guarded(mod), *f = tc->filek == 1 ? NULL : guarded(file);
	std::string t1 = text(tc->msglen), t3a = text(tc->msglen / 3, 1), t3b = text(tc->msglen / 3, 2), t3c = text(tc->msglen / 3, 3);
	char *a1 = guarded(t1), *a3a = guarded(t3a), *a3b = guarded(t3b), *a3c = guarded(t3c);
	std::string expectFull; bool compareText = true;
	switch (tc->fmtk) { case 0: expectFull = t1; break; case 2: expectFull = "42"; break; case 3: expectFull = std::string(1998, ' ') + "42"; break;
		case 5: expectFull = "(null)"; break; case 6: expectFull = ""; break; case 7: expectFull = t3a + t3b + t3c; break; default: compareText = false; }
	lp_set_handler(tc->scn == 1 ? handler : NULL); lp_set_level((rtLogLevel)tc->slevel);
	int out = -1; char tmpl[] = "/tmp/lp_capXXXXXX"; int tfd = -1;
	if (tc->scn == 2) { fflush(stdout); tfd = mkstemp(tmpl); out = dup(1); dup2(tfd, 1); }
	const int LINE = 321;
	switch (tc->fmtk) {
	case 0: lp_rtLogPrintf((rtLogLevel)tc->level, m, f, LINE, "%s", a1); break;
	case 1: lp_rtLogPrintf((rtLogLevel)tc->level, m, f, LINE, (const char *)NULL); break;
	case 2: lp_rtLogPrintf((rtLogLevel)tc->level, m, f, LINE, "%d", 42); break;
	case 3: lp_rtLogPrintf((rtLogLevel)tc->level, m, f, LINE, "%2000d", 42); break;
	case 4: { wchar_t bad[3] = { 0x7FFFFFF0, 0, 0 }; lp_rtLogPrintf((rtLogLevel)tc->level, m, f, LINE, "x%lsy", bad); break; }
	case 5: lp_rtLogPrintf((rtLogLevel)tc->level, m, f, LINE, "%s", (const char *)NULL); break;
	case 6: lp_rtLogPrintf((rtLogLevel)tc->level, m, f, LINE, ""); break;
	case 7: lp_rtLogPrintf((rtLogLevel)tc->level, m, f, LINE, "%s%s%s", a3a, a3b, a3c); break;
	}
	std::string printed;
	if (tc->scn == 2) { fflush(stdout); dup2(out, 1); close(out); char b[8192]; lseek(tfd, 0, SEEK_SET); ssize_t n; while ((n = read(tfd, b, sizeof b)) > 0) printed.append(b, n); close(tfd); unlink(tmpl); }
	unguard(m, mod.size()); unguard(f, file.size()); unguard(a1, t1.size()); unguard(a3a, t3a.size()); unguard(a3b, t3b.size()); unguard(a3c, t3c.size());

	/* reference: the message that must be delivered */
	std::string want = expectFull;
	bool cut = false;
	std::string alt = want;                                       /* exactly 1023 characters: the full text or the "..." form are both correct, a silent cut is not */
	if (compareText && want.size() > 1022) { want = want.substr(0, 1020) + "..."; cut = true; }
	bool exact1023 = compareText && alt.size() == 1023;
	if (tc->scn == 1) {
		CHECK(cap.calls == 1, "the log handler was not called exactly once");
		CHECK(cap.level == tc->level, "handler level differs");
		CHECK(cap.line == 0 && cap.file[0] == 0, "handler file / line are not \"\" / 0");
		CHECK(cap.tid == (int)syscall(SYS_gettid), "handler thread id differs");
		CHECK(cap.terminated, "message not NUL-terminated inside buff[1024]");
		if (compareText && exact1023) CHECK(std::string(cap.msg) == want || std::string(cap.msg) == alt, "a message of exactly 1023 characters lost its last character without the \"...\" mark");
		else if (compareText) CHECK(std::string(cap.msg) == want, cut ? "a long message was not delivered as 1020 characters + \"...\"" : "message differs from the formatted text (silently cut)");
		else CHECK(cap.msglen <= 1023, "message longer than 1023 characters");
	} else {
		bool shouldPrint = tc->level >= tc->slevel;
		if (!shouldPrint) CHECK(printed.empty(), "a line below sLevel was printed");
		else {
			CHECK(!printed.empty() && printed.back() == '\n', "no line printed");
			size_t p = printed.find(" -- Thread-");
			CHECK(p != std::string::npos, "line has no thread marker");
			if (ok) {
				std::string head = printed.substr(0, p), tail = printed.substr(p);
				char tid[40]; snprintf(tid, sizeof tid, " -- Thread-%d: ", (int)syscall(SYS_gettid));
				CHECK(tail.compare(0, strlen(tid), tid) == 0, "thread id in the line differs");
				if (ok && compareText && exact1023) CHECK(tail.substr(strlen(tid)) == want + "\n" || tail.substr(strlen(tid)) == alt + "\n", "a message of exactly 1023 characters lost its last character without the \"...\" mark");
				else if (ok && compareText) CHECK(tail.substr(strlen(tid)) == want + "\n", cut ? "a long message was not printed as 1020 characters + \"...\"" : "printed message differs from the formatted text (silently cut)");
				const char *lv = tc->level == 0 ? "DEBUG" : tc->level == 1 ? "INFO" : tc->level == 2 ? "WARN" : tc->level == 3 ? "ERROR" : tc->level == 4 ? "FATAL" : "OUT-OF-BOUNDS";
				CHECK(head.find(std::string(" ") + lv + " ") != std::string::npos, "level text differs");
				std::string base = tc->filek == 0 ? "file.c" : tc->filek == 2 ? "nodir.c" : tc->filek == 3 ? "" : "(null)";
				CHECK(head.size() >= base.size() + 4 && head.compare(head.size() - base.size() - 4, base.size() + 4, base + ":321") == 0, "file name / line in the line differs");
				CHECK(head.size() >= base.size() + 5 && head[head.size() - base.size() - 5] == ' ', "the directory part of the file name was not trimmed");
				if (tc->modk == 0) CHECK(head.find("  mod        ") != std::string::npos, "module column differs");
				if (tc->modk == 2) CHECK(head.find(text(300, 5)) != std::string::npos, "300 character module cut");
			}
		}
	}
	printf("    calls=%d msglen=%zu printed=%zu bytes\n", cap.calls, cap.msglen, printed.size()); fflush(stdout);
	lp_set_handler(NULL);
	return ok;
}
}

extern "C" void run_all_tests_rtLogPrintf(void)
{
	int pass = 0, fail = 0, confirmed = 0;
	const char *only = getenv("LP_ONLY");
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	for (int i = 0; lp_suite[i].test_name != NULL; i++) {
		lp_case_t *test = &lp_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		bool isCrash = strncmp(test->test_name, "crash_", 6) == 0;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		if (isCrash && fork_crash) {
			pid_t pid = fork();
			if (pid == 0) { int ok = run(test); _exit(ok ? 0 : 3); }
			int st = 0; waitpid(pid, &st, 0);
			if (WIFSIGNALED(st) || (WIFEXITED(st) && WEXITSTATUS(st) != 0 && WEXITSTATUS(st) != 3)) { confirmed++; fail++; printf("===== %s: CRASH CONFIRMED =====\n", test->test_name); }
			else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
			else { fail++; printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name); }
			continue;
		}
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rtLogPrintf: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, confirmed);
}
