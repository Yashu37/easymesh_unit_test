/*
 * TEST RUNNER: rtConnection_ReadAndDropBytes_test
 *
 * The function takes no pointer: only a descriptor number and a count. The runner builds an AF_UNIX socketpair, the peer writes A bytes (pattern i*7+3) and, for the blocking scenario, closes;
 * after the call the runner reads what is LEFT in the socket and compares it with the pattern from offset min(N, A) on: exactly min(N, A) bytes must be consumed, the rest kept in order.
 * Poison: there is no caller buffer to hand the function, so the guarded objects are the ones the runner owns: the runner's "rest" buffer (exact size + ROD_GUARD, poisoned while the call runs,
 * unpoisoned for the comparison) so a stray write of the dropped data into caller memory would be caught; buff[512] and fd_set read_fds (128 bytes) are the function's own stack arrays and are
 * covered by ASan's stack redzones - FD_SET with fd >= 1024 or fd <= -65 writes outside read_fds and ASan reports stack-buffer-overflow / underflow (crash_* rows).
 * crash_* rows run LAST and UNFORKED; FORK_CRASH=1 forks them and prints "CRASH CONFIRMED". RD_ONLY=<name> runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <limits.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <vector>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include <rtError.h>

namespace {
char why[400];
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)
void on_alarm(int) {}

int run(const rd_case_t *tc)
{
	why[0] = 0; int ok = 1;
	int sv[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
	unsigned A = tc->A;
	std::vector<unsigned char> data(A); for (unsigned i = 0; i < A; i++) data[i] = (unsigned char)(i * 7 + 3);
	int sb = 1 << 20; setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &sb, sizeof sb); setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &sb, sizeof sb);
	pid_t writer = -1;
	if (tc->scn == 3) {
		writer = fork();
		if (writer == 0) { usleep(120000); size_t off = 0; while (off < A) { ssize_t n = send(sv[1], data.data() + off, A - off, 0); if (n <= 0) break; off += n; } _exit(0); }
	} else {
		size_t off = 0; while (off < A) { ssize_t n = send(sv[1], data.data() + off, A - off, MSG_DONTWAIT); if (n <= 0) break; off += n; }
		if (tc->scn == 1) shutdown(sv[1], SHUT_WR);
	}
	if (tc->scn == 2) fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_NONBLOCK);
	if (tc->scn == 3) { struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = on_alarm; sigaction(SIGALRM, &sa, NULL); struct itimerval it = {{0, 0}, {0, 30000}}; setitimer(ITIMER_REAL, &it, NULL); }
	int fd = sv[0], extra = -1; bool valid = true;
	switch (tc->fdmode) {
	case 1: { int s2[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, s2); fd = s2[0]; close(s2[0]); close(s2[1]); valid = false; break; }
	case 2: extra = dup2(sv[0], 1023); fd = 1023; break;
	case 3: fd = -1; valid = false; break;
	case 4: fd = -100; valid = false; break;
	case 5: extra = dup2(sv[0], 1024); fd = 1024; break;
	case 6: extra = dup2(sv[0], 1100); fd = 1100; break;
	}
	if ((tc->fdmode == 2 || tc->fdmode == 5 || tc->fdmode == 6) && extra != fd) { snprintf(why, sizeof why, "could not dup to fd %d (ulimit -n)", fd); return 0; }
	size_t consumed = A < tc->N ? A : tc->N;
	size_t restN = A - consumed;
	unsigned char *rest = (unsigned char *)malloc(restN + 1 + ROD_GUARD); memset(rest, 0x5A, restN + 1 + ROD_GUARD);
	__asan_poison_memory_region(rest, restN + 1 + ROD_GUARD);                  /* the runner's own buffer must stay untouched during the call */
	rtError rc = _rtConnection_ReadAndDropBytes(fd, tc->N);
	__asan_unpoison_memory_region(rest, restN + 1 + ROD_GUARD);
	if (tc->scn == 3) { struct itimerval z = {{0, 0}, {0, 0}}; setitimer(ITIMER_REAL, &z, NULL); }

	rtError want;
	if (tc->N == 0) want = RT_OK;
	else if (!valid) want = rtErrorFromErrno(EBADF);
	else if (A >= tc->N) want = RT_OK;
	else if (tc->scn == 2) want = rtErrorFromErrno(EAGAIN);
	else want = rtErrorFromErrno(ENOTCONN);
	CHECK(rc == want, "return value differs from the expected result");
	if (valid || tc->N == 0) {
		if (tc->scn == 3 && writer > 0) waitpid(writer, NULL, 0);
		if (tc->scn == 3) shutdown(sv[1], SHUT_WR);
		size_t got = 0; for (;;) { ssize_t n = recv(sv[0], rest + got, restN + 1 - got, MSG_DONTWAIT); if (n <= 0) break; got += n; if (got >= restN + 1) break; }
		CHECK(got == restN, "the amount of data left in the socket differs: wrong number of bytes consumed");
		if (ok && restN) CHECK(memcmp(rest, data.data() + consumed, restN) == 0, "the bytes left in the socket are not the ones after the dropped part");
	}
	printf("    rc=%d (expected %d), consumed expected %zu\n", (int)rc, (int)want, consumed); fflush(stdout);
	free(rest);
	if (extra >= 0) close(extra);
	close(sv[0]); close(sv[1]);
	return ok;
}
}

extern "C" void run_all_tests_rtConnection_ReadAndDropBytes(void)
{
	int pass = 0, fail = 0, confirmed = 0, crashes = 0;
	const char *only = getenv("RD_ONLY");
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	for (int i = 0; rd_suite[i].test_name != NULL; i++) {
		rd_case_t *test = &rd_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		bool isCrash = strncmp(test->test_name, "crash_", 6) == 0;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		if (isCrash && fork_crash) {
			crashes++;
			pid_t pid = fork();
			if (pid == 0) { int ok = run(test); _exit(ok ? 0 : 3); }
			int st = 0; waitpid(pid, &st, 0);
			if (WIFEXITED(st) && WEXITSTATUS(st) != 0 && WEXITSTATUS(st) != 3) { confirmed++; fail++; printf("===== %s: CRASH CONFIRMED (ASan exit %d) =====\n", test->test_name, WEXITSTATUS(st)); }
			else if (WIFSIGNALED(st)) { confirmed++; fail++; printf("===== %s: CRASH CONFIRMED (signal %d) =====\n", test->test_name, WTERMSIG(st)); }
			else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
			else { fail++; printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name); }
			continue;
		}
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rtConnection_ReadAndDropBytes: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, confirmed);
}
