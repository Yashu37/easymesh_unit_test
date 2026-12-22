/*
 * TEST RUNNER: rtSocketStorage_FromString_test
 *
 * Calls fs_rtSocketStorage_FromString and compares the result with an independent reference parser written in the runner (strict decimal port 0..65535, host classified numeric v4 /
 * numeric v6 / interface name, validity decided by inet_pton, "lo" = 127.0.0.1).
 * Poison (here, never in the handler): ROD_GUARD bytes behind the exact-size address string (guard inside the same chunk, poisoned from the NUL on) and behind the exact-size
 * struct sockaddr_storage (the function writes a sockaddr_in / in6 / un into it and must stay inside its 128 bytes); the storage is pre-filled with 0xA5 so an unfilled or half filled
 * result is visible. ip[128] / temp[64] are the function's own stack arrays (ASan stack redzones).
 * crash_* rows run LAST and UNFORKED; FORK_CRASH=1 forks them and prints "CRASH CONFIRMED". FS_ONLY=<name> runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <string>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include <rtError.h>

namespace {
char why[500];
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)

enum Kind { OK_V4, OK_V6, OK_UNIX, INVALID, ERRANY };
struct Exp { Kind k; uint16_t port; struct in_addr a4; struct in6_addr a6; std::string path; };

bool allIn(const std::string &s, const char *set) { return s.find_first_not_of(set) == std::string::npos; }

Exp reference(const std::string &a)
{
	Exp e; e.k = INVALID; e.port = 0; memset(&e.a4, 0, sizeof e.a4); memset(&e.a6, 0, sizeof e.a6);
	if (a.compare(0, 7, "unix://") == 0) { e.k = OK_UNIX; e.path = a.substr(7, 107); return e; }
	if (a.compare(0, 6, "tcp://") != 0) return e;
	std::string rest = a.substr(6);
	size_t c = rest.rfind(':');
	if (c == std::string::npos) return e;
	std::string host = rest.substr(0, c), port = rest.substr(c + 1);
	if (host.size() >= 128 || host.empty()) return e;
	if (port.empty() || !allIn(port, "0123456789")) return e;
	if (port.size() > 5 || strtol(port.c_str(), NULL, 10) > 65535) return e;
	e.port = (uint16_t)strtol(port.c_str(), NULL, 10);
	if (allIn(host, "0123456789.")) { if (inet_pton(AF_INET, host.c_str(), &e.a4) != 1) { e.k = INVALID; return e; } e.k = OK_V4; return e; }
	if (host.find(':') != std::string::npos) { if (inet_pton(AF_INET6, host.c_str(), &e.a6) != 1) { e.k = INVALID; return e; } e.k = OK_V6; return e; }
	if (host == "lo") { inet_pton(AF_INET, "127.0.0.1", &e.a4); e.k = OK_V4; return e; }
	e.k = ERRANY; return e;
}

int run(const fs_case_t *tc)
{
	why[0] = 0; int ok = 1;
	std::string addr;
	if (tc->gen == 1) addr = "tcp://" + std::string(tc->genlen, 'h') + ":1883";
	else if (tc->gen == 3) addr = "tcp://" + std::string(tc->genlen, '1') + ":1883";
	else if (tc->gen == 2) addr = "unix://" + std::string(tc->genlen, 'p');
	else if (tc->addr) addr = tc->addr;
	bool nullAddr = tc->gen == 0 && tc->addr == NULL;
	char *a = NULL;
	if (!nullAddr) { a = (char *)malloc(addr.size() + 1 + ROD_GUARD); memset(a, 0x5A, addr.size() + 1 + ROD_GUARD); memcpy(a, addr.c_str(), addr.size() + 1); __asan_poison_memory_region(a + addr.size() + 1, ROD_GUARD); }
	struct sockaddr_storage *ss = NULL;
	if (!tc->null_ss) { ss = (struct sockaddr_storage *)malloc(sizeof(*ss) + ROD_GUARD); memset(ss, 0xA5, sizeof(*ss) + ROD_GUARD); __asan_poison_memory_region((char *)ss + sizeof(*ss), ROD_GUARD); }

	rtError rc = fs_rtSocketStorage_FromString(ss, a);

	if (a) __asan_unpoison_memory_region(a + addr.size() + 1, ROD_GUARD);
	if (ss) __asan_unpoison_memory_region((char *)ss + sizeof(*ss), ROD_GUARD);
	if (nullAddr || tc->null_ss) {
		CHECK(rc == RT_ERROR_INVALID_ARG, "a NULL argument did not return RT_ERROR_INVALID_ARG");
	} else {
		Exp e = reference(addr);
		unsigned char *raw = (unsigned char *)ss;
		switch (e.k) {
		case OK_V4: {
			struct sockaddr_in *v4 = (struct sockaddr_in *)ss;
			CHECK(rc == RT_OK, "valid IPv4 address was not accepted");
			CHECK(ss->ss_family == AF_INET && v4->sin_family == AF_INET, "family is not AF_INET");
			CHECK(v4->sin_port == htons(e.port), "port differs");
			CHECK(memcmp(&v4->sin_addr, &e.a4, 4) == 0, "IPv4 address bytes differ");
			break; }
		case OK_V6: {
			struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)ss;
			CHECK(rc == RT_OK, "valid IPv6 address was not accepted (returned an error)");
			CHECK(ss->ss_family == AF_INET6, "family is not AF_INET6");
			CHECK(v6->sin6_port == htons(e.port), "port differs");
			CHECK(memcmp(&v6->sin6_addr, &e.a6, 16) == 0, "IPv6 address bytes differ");
			break; }
		case OK_UNIX: {
			struct sockaddr_un *un = (struct sockaddr_un *)ss;
			CHECK(rc == RT_OK, "unix address was not accepted");
			CHECK(un->sun_family == AF_UNIX, "family is not AF_UNIX");
			CHECK(un->sun_path[sizeof(un->sun_path) - 1] == 0 || e.path.size() < sizeof(un->sun_path), "sun_path not terminated");
			CHECK(strlen(un->sun_path) == e.path.size() && memcmp(un->sun_path, e.path.data(), e.path.size()) == 0, "path differs");
			break; }
		case INVALID:
			CHECK(rc != RT_OK, "an invalid address returned RT_OK although the storage was not filled");
			CHECK(rc == RT_ERROR_INVALID_ARG, "an invalid address did not return RT_ERROR_INVALID_ARG");
			break;
		case ERRANY:
			CHECK(rc != RT_OK, "an unknown interface name returned RT_OK although the storage was not filled");
			break;
		}
		(void)raw;
	}
	printf("    rc=%d addr_len=%zu\n", (int)rc, addr.size()); fflush(stdout);
	free(a); free(ss);
	return ok;
}
}

extern "C" void run_all_tests_rtSocketStorage_FromString(void)
{
	int pass = 0, fail = 0, confirmed = 0;
	const char *only = getenv("FS_ONLY");
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	for (int i = 0; fs_suite[i].test_name != NULL; i++) {
		fs_case_t *test = &fs_suite[i];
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
	printf("rtSocketStorage_FromString: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, confirmed);
}
