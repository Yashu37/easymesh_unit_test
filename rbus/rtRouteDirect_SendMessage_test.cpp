/*
 * TEST RUNNER: rtRouteDirect_SendMessage_test
 *
 * One end of an AF_UNIX socketpair is pClient->clientFD; the runner reads the other end and decodes the stream with the real rtMessageHeader_Decode, comparing header fields and payload with the
 * values it passed (independent reference).
 * Poison (here, never in the handler): ROD_GUARD bytes behind every exact-size runner object the function reads - the rtPrivateClientInfo (guard inside the same chunk behind the struct, so a
 * read of clientTopic past its 256 bytes hits poison) and the payload buffer (the sendmsg iovec is checked by ASan). buffer[8192] is a static array of the function and send_vec[2] is on its
 * stack (ASan redzone). The clientTopic of the "not terminated" row is 256 non-NUL bytes.
 * crash_* rows run LAST and UNFORKED; FORK_CRASH=1 forks them and prints "CRASH CONFIRMED". RS_ONLY=<name> runs one case.
 */
#define MSG_ROUNDTRIP_TIME 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <vector>
#include <string>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include <rtError.h>
#include <rtMessageHeader.h>

namespace {
char why[500];
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)

std::vector<unsigned char> drain(int fd)
{
	std::vector<unsigned char> v; unsigned char tmp[65536];
	for (;;) { ssize_t n = recv(fd, tmp, sizeof tmp, MSG_DONTWAIT); if (n <= 0) break; v.insert(v.end(), tmp, tmp + n); }
	return v;
}

int run(const rs_case_t *tc)
{
	why[0] = 0; int ok = 1; int scn = tc->scn;
	int sv[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
	std::string topic = tc->topick == 0 ? "Device.Topic" : tc->topick == 1 ? "" : tc->topick == 2 ? std::string(255, 'T') : tc->topick == 4 ? "t" : std::string(256, 'U');
	bool unterminated = tc->topick == 3;
	size_t plen = tc->len > 0 ? (size_t)tc->len : 0;
	std::vector<unsigned char> payload(plen); for (size_t i = 0; i < plen; i++) payload[i] = (unsigned char)(i * 7 + 3);
	rtPrivateClientInfo *cl = (rtPrivateClientInfo *)malloc(sizeof(*cl) + ROD_GUARD); memset(cl, 0, sizeof(*cl) + ROD_GUARD);
	cl->clientFD = sv[0]; cl->clientID = tc->cid;
	memcpy(cl->clientTopic, topic.data(), topic.size() < sizeof(cl->clientTopic) ? topic.size() : sizeof(cl->clientTopic));
	uint8_t *buff = plen ? (uint8_t *)malloc(plen + ROD_GUARD) : (uint8_t *)malloc(16 + ROD_GUARD);
	size_t bl = plen ? plen : 16; memset(buff, 0x5A, bl + ROD_GUARD); if (plen) memcpy(buff, payload.data(), plen);
	if (scn == 8) { int sb = 2048; setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sb, sizeof sb); fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_NONBLOCK); }
	if (scn == 10) { fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_NONBLOCK); char junk[4096]; memset(junk, 1, sizeof junk); while (send(sv[0], junk, sizeof junk, MSG_NOSIGNAL) > 0) {} }
	if (scn == 6) close(sv[1]);
	if (scn == 7) cl->clientFD = -1;
	if (scn == 5) { int s2[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, s2); cl->clientFD = s2[0]; close(s2[0]); close(s2[1]); }
	size_t topicLen = unterminated ? 256 : topic.size();
	size_t hdrLen = 72 + topicLen;
	__asan_poison_memory_region((char *)cl + sizeof(*cl), ROD_GUARD); __asan_poison_memory_region(buff + bl, ROD_GUARD);
	const rtPrivateClientInfo *arg = scn == 2 ? NULL : cl;
	const uint8_t *barg = scn == 3 ? NULL : buff;

	rtError rc = rs_rtRouteDirect_SendMessage(arg, barg, tc->len, tc->sub, tc->raw != 0);
	rtError rc2 = RT_OK;
	if (scn == 9) rc2 = rs_rtRouteDirect_SendMessage(arg, barg, tc->len, tc->sub, tc->raw != 0);
	__asan_unpoison_memory_region((char *)cl + sizeof(*cl), ROD_GUARD); __asan_unpoison_memory_region(buff + bl, ROD_GUARD);
	std::vector<unsigned char> wire = (scn == 5 || scn == 7 || scn == 6 || scn == 2) ? std::vector<unsigned char>() : drain(sv[1]);
	if (scn == 10) wire.clear();

	if (unterminated) { CHECK(rc == RT_ERROR, "a topic array without a terminating NUL was not rejected with RT_ERROR"); CHECK(wire.empty(), "a message was sent although the topic array is not terminated"); }
	else if (scn == 2 || scn == 3 || scn == 4) { CHECK(rc == RT_ERROR, "a bad argument did not return RT_ERROR"); CHECK(wire.empty(), "bytes were written to the socket for a bad argument"); }
	else if (scn == 5 || scn == 7) { CHECK(rc == rtErrorFromErrno(EBADF), "an invalid descriptor did not return the EBADF error"); }
	else if (scn == 6) { CHECK(rc == RT_FAIL, "a closed peer did not return RT_FAIL"); }
	else if (scn == 10) { CHECK(rc == RT_FAIL, "a full non-blocking socket did not return RT_FAIL"); }
	else if (scn == 8) {
		if (rc == RT_OK) CHECK(wire.size() == hdrLen + plen, "RT_OK was returned but only part of the message is on the wire (torn message)");
		else CHECK(wire.empty(), "an error was returned but part of the message is on the wire");
	} else {
		CHECK(rc == RT_OK && rc2 == RT_OK, "send failed");
		size_t pos = 0, msgs = scn == 9 ? 2 : 1;
		for (size_t m = 0; m < msgs && ok; m++) {
			CHECK(wire.size() >= pos + 72, "message shorter than a header");
			if (!ok) break;
			rtMessageHeader h; rtMessageHeader_Init(&h);
			CHECK(rtMessageHeader_Decode(&h, wire.data() + pos) == RT_OK, "header does not decode");
			CHECK(h.sequence_number == 1, "sequence number differs");
			CHECK(h.flags == (uint32_t)rtMessageFlags_RawBinary, "flags differ");
			CHECK(h.control_data == (tc->raw ? tc->sub : (uint32_t)tc->cid), tc->raw ? "control data is not the subscription id" : "control data is not the client id");
			CHECK(std::string(h.topic) == topic, "topic differs");
			CHECK(h.reply_topic[0] == 0, "reply topic not empty");
			CHECK(h.payload_length == plen, "payload length differs");
			if (!ok) break;
			size_t body = pos + h.header_length;
			CHECK(wire.size() >= body + plen, "payload shorter than announced");
			if (ok) CHECK(memcmp(wire.data() + body, payload.data(), plen) == 0, "payload bytes differ");
			pos = body + plen;
		}
		if (ok) CHECK(pos == wire.size(), "extra bytes on the wire");
	}
	printf("    rc=%d rc2=%d wire=%zu bytes\n", (int)rc, (int)rc2, wire.size()); fflush(stdout);
	close(sv[0]); if (scn != 6) close(sv[1]);
	free(cl); free(buff);
	return ok;
}
}

extern "C" void run_all_tests_rtRouteDirect_SendMessage(void)
{
	int pass = 0, fail = 0, confirmed = 0;
	const char *only = getenv("RS_ONLY");
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	for (int i = 0; rs_suite[i].test_name != NULL; i++) {
		rs_case_t *test = &rs_suite[i];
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
	printf("rtRouteDirect_SendMessage: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, confirmed);
}
