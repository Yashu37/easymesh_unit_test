/*
 * TEST RUNNER: check_router_test
 *
 * Fills a struct _cr_conn (cr_conn.h) with the remote endpoint of the row, sets the stand-in dynamic loader / v_secure_system behaviour (library present, symbol present, ping result), calls
 * ck_check_router and checks with an independent model: the dlopen path, the number of dlsym / dlclose calls, the exact ping command line, and whether and with which arguments
 * rtConnection_ConnectAndRegister was requested.
 * Poison (here, never in the handler): the connection is an exact-size heap object (sizeof(struct _cr_conn) bytes) with ROD_GUARD bytes behind it inside the same chunk, poisoned from the end of the
 * struct while the function runs. remote_addr[128] is the function's own stack array (ASan redzone).
 * crash_* rows run LAST and UNFORKED; FORK_CRASH=1 forks them and prints "CRASH CONFIRMED" (a non-zero exit status of the child, here exit(1), counts). CK_ONLY=<name> runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include "cr_conn.h"
#include <rtError.h>

namespace {
char why[500];
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)

int run(const ck_case_t *tc)
{
	why[0] = 0; int ok = 1;
	size_t csz = sizeof(struct _cr_conn);
	struct _cr_conn *con = (struct _cr_conn *)malloc(csz + ROD_GUARD); memset(con, 0, csz + ROD_GUARD);
	std::string addr;      /* what a host ping must be given; "" = no ping expected */
	switch (tc->kind) {
	case 1: case 2: {
		struct sockaddr_in *a = (struct sockaddr_in *)&con->remote_endpoint; a->sin_family = AF_INET; a->sin_port = htons(tc->kind == 1 ? 10001 : 80);
		inet_pton(AF_INET, tc->kind == 1 ? "127.0.0.1" : "10.1.2.3", &a->sin_addr); addr = tc->kind == 1 ? "127.0.0.1" : "10.1.2.3"; break; }
	case 3: case 4: case 6: {
		struct sockaddr_un *u = (struct sockaddr_un *)&con->remote_endpoint; u->sun_family = AF_UNIX;
		std::string p = tc->kind == 3 ? "/tmp/rtrouted" : tc->kind == 4 ? "/tmp/x;touch /tmp/ck_pwned;#" : std::string("/tmp/") + std::string(94, 'p');
		strcpy(u->sun_path, p.c_str()); break; }
	case 5: {
		struct sockaddr_in6 *a = (struct sockaddr_in6 *)&con->remote_endpoint; a->sin6_family = AF_INET6; a->sin6_port = htons(9000); inet_pton(AF_INET6, "::1", &a->sin6_addr); addr = "::1"; break; }
	default: break;
	}
	ck_lib = tc->lib; ck_sym = tc->sym; ck_ping_rc = tc->ping_rc;
	ck_open_calls = ck_sym_calls = ck_close_calls = ck_ping_calls = ck_reconnect_calls = 0; ck_open_path[0] = 0; ck_cmd[0] = 0; ck_reconnect_time_ptr = ck_reconnect_con = NULL;

	__asan_poison_memory_region((char *)con + csz, ROD_GUARD);
	ck_check_router(tc->nullcon ? NULL : con);
	__asan_unpoison_memory_region((char *)con + csz, ROD_GUARD);

	if (tc->nullcon) {
		CHECK(ck_open_calls == 0 && ck_sym_calls == 0 && ck_close_calls == 0 && ck_ping_calls == 0 && ck_reconnect_calls == 0, "a NULL connection did something");
	} else if (!tc->lib) {
		CHECK(ck_open_calls == 1, "the library was not opened once");
		CHECK(ck_sym_calls == 0 && ck_close_calls == 0, "symbol lookup or dlclose although the library failed to load");
		CHECK(ck_ping_calls == 0 && ck_reconnect_calls == 0, "ping or reconnect without the library");
	} else if (!tc->sym) {
		CHECK(ck_open_calls == 1 && ck_sym_calls == 1, "open / symbol lookup count differs");
		CHECK(ck_ping_calls == 0 && ck_reconnect_calls == 0, "ping or reconnect without the symbol");
		CHECK(ck_close_calls == 1, "the library handle was not released (dlclose) after the symbol lookup failed");
	} else {
		CHECK(ck_open_calls == 1 && strcmp(ck_open_path, "/usr/lib/libsecure_wrapper.so") == 0, "wrong library opened");
		CHECK(ck_sym_calls == 1, "symbol looked up not exactly once");
		if (addr.empty()) {
			CHECK(ck_ping_calls == 0, std::string("a non-host endpoint was pinged: '" + std::string(ck_cmd) + "'").c_str());
			CHECK(ck_reconnect_calls == 0, "a reconnect was forced for an endpoint that is not a host");
		} else {
			std::string want = "ping -c 1 " + addr + " > /dev/null";
			CHECK(ck_ping_calls == 1, "ping not run exactly once");
			CHECK(want == ck_cmd, ("ping command differs: got '" + std::string(ck_cmd) + "' expected '" + want + "'").c_str());
			if (tc->ping_rc == 0) CHECK(ck_reconnect_calls == 0, "reconnect requested although the ping succeeded");
			else {
				CHECK(ck_reconnect_calls == 1, "reconnect not requested exactly once after a failed ping");
				CHECK(ck_reconnect_con == (void *)con && ck_reconnect_time_ptr == (void *)&con->reader_reconnect_time, "reconnect called with other arguments than (con, &con->reader_reconnect_time)");
			}
		}
		CHECK(ck_close_calls == 1, "the library handle was not released exactly once");
		CHECK(strchr(ck_cmd, ';') == NULL, "shell metacharacter from the endpoint reached the command line unquoted");
	}
	printf("    open=%d sym=%d close=%d ping=%d reconnect=%d cmd='%s'\n", ck_open_calls, ck_sym_calls, ck_close_calls, ck_ping_calls, ck_reconnect_calls, ck_cmd); fflush(stdout);
	free(con);
	return ok;
}
}

extern "C" void run_all_tests_check_router(void)
{
	int pass = 0, fail = 0, confirmed = 0;
	const char *only = getenv("CK_ONLY");
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	for (int i = 0; ck_suite[i].test_name != NULL; i++) {
		ck_case_t *test = &ck_suite[i];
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
	printf("check_router: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, confirmed);
}
