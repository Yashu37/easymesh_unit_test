/*
 * TEST RUNNER: rtRouted_RegisterNewClient_test
 *
 * Builds the remote endpoint, calls rn_rtRouted_RegisterNewClient and reads every registered client back from gClients (rn_gClients); an independent model computes the peer address text (own dotted
 * quad / "unix://" + path cut at 107 / IPv6 via libc inet_ntop), the ident "<addr>:<port>/<fd>" cut at 127, and the expected initial state of the client.
 * Poison (here, never in the handler): the endpoint is an exact-size sockaddr_storage (128 bytes) heap object with ROD_GUARD bytes behind it inside the same chunk, poisoned from byte 128 on, so a read
 * past it by memcpy is reported as use-after-poison. The client (rtConnectedClient), its 8192 byte buffers and remote_address[108] belong to the function (heap / stack redzones); the runner also
 * checks both buffers are zero for all 8192 bytes.
 * crash_* rows run LAST and UNFORKED; FORK_CRASH=1 forks them and prints "CRASH CONFIRMED". RN_ONLY=<name> runs one case.
 */
#define MSG_ROUNDTRIP_TIME 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <string>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include <rtError.h>
#include <rtVector.h>
#include <rtMessageHeader.h>

namespace {
char why[500];
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)

void freeClientRn(void *p) { rtConnectedClient *c = (rtConnectedClient *)p; free(c->read_buffer); free(c->send_buffer); free(c); }

int run(const rn_case_t *tc)
{
	why[0] = 0; int ok = 1;
	rtVector_Create(&rn_gClients);
	struct sockaddr_storage *ss = NULL;
	std::string addr; int port = 0;
	if (tc->fam != 5) {
		ss = (struct sockaddr_storage *)malloc(sizeof(*ss) + ROD_GUARD);
		memset(ss, tc->fam == 6 ? 0x41 : 0, sizeof(*ss)); memset((char *)ss + sizeof(*ss), 0x5A, ROD_GUARD);
		if (tc->fam == 1 || tc->fam == 6) {
			struct sockaddr_in *v4 = (struct sockaddr_in *)ss; v4->sin_family = AF_INET; v4->sin_port = htons((uint16_t)tc->port);
			static const unsigned char ips[4][4] = {{127,0,0,1},{255,255,255,255},{0,0,0,0},{10,20,30,40}};
			memcpy(&v4->sin_addr, ips[tc->ip], 4);
			char b[32]; snprintf(b, sizeof b, "%d.%d.%d.%d", ips[tc->ip][0], ips[tc->ip][1], ips[tc->ip][2], ips[tc->ip][3]);
			addr = b; port = tc->port;
		} else if (tc->fam == 2) {
			struct sockaddr_un *un = (struct sockaddr_un *)ss; un->sun_family = AF_UNIX;
			std::string path;
			if (tc->plen == -1) { memset(un->sun_path, 'q', sizeof(un->sun_path)); path = std::string(sizeof(un->sun_path), 'q'); }
			else if (tc->plen == -2) { memset((char *)ss + 2, 'z', sizeof(*ss) - 2); path = std::string(sizeof(*ss) - 2, 'z'); }
			else { for (int i = 0; i < tc->plen; i++) un->sun_path[i] = (char)('a' + i % 26), path += (char)('a' + i % 26); }
			addr = "unix://" + path; if (addr.size() > 107) addr.resize(107);
		} else if (tc->fam == 3) {
			struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)ss; v6->sin6_family = AF_INET6; v6->sin6_port = htons((uint16_t)tc->port); inet_pton(AF_INET6, "::1", &v6->sin6_addr);
			addr = "::1"; port = tc->port;
		} else if (tc->fam == 4) { addr = ""; }
	}
	struct sockaddr_storage keep; if (ss) memcpy(&keep, ss, sizeof(keep));
	if (ss) __asan_poison_memory_region((char *)ss + sizeof(*ss), ROD_GUARD);

	for (int i = 0; i < tc->count; i++) rn_rtRouted_RegisterNewClient(tc->fd + i, ss);
	if (ss) { __asan_unpoison_memory_region((char *)ss + sizeof(*ss), ROD_GUARD); }

	if (tc->fam == 5) {
		CHECK(rtVector_Size(rn_gClients) == 0, "a NULL endpoint registered a client");
	} else {
		CHECK(rtVector_Size(rn_gClients) == (size_t)tc->count, "number of registered clients differs");
		for (int i = 0; i < tc->count && ok; i++) {
			rtConnectedClient *c = (rtConnectedClient *)rtVector_At(rn_gClients, i);
			CHECK(c != NULL, "client missing");
			if (!ok) break;
			int fd = tc->fd + i;
			char want[256]; snprintf(want, sizeof want, "%s:%d/%d", addr.c_str(), port, fd); std::string wi = want; if (wi.size() > 127) wi.resize(127);
			CHECK(std::string(c->ident) == wi, (std::string("ident differs: got '") + c->ident + "' expected '" + wi + "'").c_str());
			CHECK(c->fd == fd, "fd differs");
			CHECK(c->state == rtConnectionState_ReadHeaderPreamble, "state differs");
			CHECK(c->bytes_read == 0, "bytes_read not 0");
			CHECK(c->bytes_to_read == RTMESSAGEHEADER_PREAMBLE_LENGTH, "bytes_to_read differs");
			CHECK(c->read_buffer_capacity == RTMSG_CLIENT_READ_BUFFER_SIZE, "read_buffer_capacity differs");
			CHECK(c->read_buffer && c->send_buffer && c->read_buffer != c->send_buffer, "buffers not allocated or the same");
			if (ok) { int z = 1; for (size_t k = 0; k < RTMSG_CLIENT_READ_BUFFER_SIZE; k++) if (c->read_buffer[k] || c->send_buffer[k]) { z = 0; break; } CHECK(z, "a buffer is not zeroed"); }
			CHECK(memcmp(&c->endpoint, &keep, sizeof(keep)) == 0, "endpoint is not a copy of the remote endpoint");
			CHECK(c->inbox[0] == 0, "inbox not empty");
			CHECK(c->header.sequence_number == 0 && c->header.topic_length == 0 && c->header.topic[0] == 0, "header not initialised");
		}
	}
	if (ok && tc->fam != 5) printf("    ident[0]=%s\n", ((rtConnectedClient *)rtVector_At(rn_gClients, 0))->ident);
	fflush(stdout);
	rtVector_Destroy(rn_gClients, freeClientRn); rn_gClients = NULL;
	free(ss);
	return ok;
}
}

extern "C" void run_all_tests_rtRouted_RegisterNewClient(void)
{
	int pass = 0, fail = 0, confirmed = 0;
	const char *only = getenv("RN_ONLY");
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	for (int i = 0; rn_suite[i].test_name != NULL; i++) {
		rn_case_t *test = &rn_suite[i];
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
	printf("rtRouted_RegisterNewClient: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, confirmed);
}
