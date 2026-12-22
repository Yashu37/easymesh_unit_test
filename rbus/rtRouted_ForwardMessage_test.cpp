/*
 * TEST RUNNER: rtRouted_ForwardMessage_test
 *
 * One end of an AF_UNIX socketpair is subscription->client->fd; the runner reads the other end, decodes the stream with the real rtMessageHeader_Decode and compares header fields, topics, T1..T5 and payload
 * bytes with the values it passed (independent reference).
 * Poison (here, never in the handler): ROD_GUARD bytes behind EVERY exact-size runner object the function touches, guard inside the same chunk so a read or write past the object hits poison:
 * the rtMessageHeader hdr (read), the rtSubscription, the rtConnectedClient, the 8192 byte send_buffer (written by rtMessageHeader_Encode) and the payload buffer (read by sendmsg). The function's own
 * new_header and send_vec are stack objects (ASan redzones).
 * crash_* rows run LAST and UNFORKED; FORK_CRASH=1 forks them and prints "CRASH CONFIRMED". FM_ONLY=<name> runs one case.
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
std::string topicOf(int k, const char *dflt) { return k == 0 ? dflt : k == 1 ? "" : std::string(255, k == 2 ? 'T' : 'U'); }

void *guarded(size_t sz) { char *p = (char *)malloc(sz + ROD_GUARD); memset(p, 0, sz + ROD_GUARD); return p; }
void poison(void *p, size_t sz) { if (p) __asan_poison_memory_region((char *)p + sz, ROD_GUARD); }
void unpoison(void *p, size_t sz) { if (p) __asan_unpoison_memory_region((char *)p + sz, ROD_GUARD); }

int run(const fm_case_t *tc)
{
	why[0] = 0; int ok = 1; int scn = tc->scn;
	int sv[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
	size_t plen = tc->n > 0 ? (size_t)tc->n : 0;
	std::vector<unsigned char> payload(plen); for (size_t i = 0; i < plen; i++) payload[i] = (unsigned char)(i * 11 + 5);
	std::string topic = topicOf(tc->topick, "Device.Topic"), rtopic = topicOf(tc->rtopick, "Reply.Topic");

	rtMessageHeader *hdr = (rtMessageHeader *)guarded(sizeof(*hdr));
	if (scn == 12) memset(hdr, 0x41, sizeof(*hdr));   /* uninitialised-looking header: padding and fields non-zero */
	hdr->version = 1; hdr->header_length = 100; hdr->sequence_number = 77; hdr->flags = tc->flags; hdr->control_data = 999;
	hdr->payload_length = tc->plen < 0 ? (tc->n > 0 ? (uint32_t)tc->n : 0) : (uint32_t)tc->plen;
	hdr->topic_length = (uint32_t)topic.size(); hdr->reply_topic_length = (uint32_t)rtopic.size();
	if (tc->topick == 3) memset(hdr->topic, 'U', sizeof(hdr->topic)); else memcpy(hdr->topic, topic.c_str(), topic.size() + 1);
	if (tc->rtopick == 3) memset(hdr->reply_topic, 'U', sizeof(hdr->reply_topic)); else memcpy(hdr->reply_topic, rtopic.c_str(), rtopic.size() + 1);
	uint64_t T[5] = {111, 222, 333, 444, 555};
	if (scn == 12) for (int i = 0; i < 5; i++) T[i] = 0x4141414141414141ULL;
	hdr->T1 = T[0]; hdr->T2 = T[1]; hdr->T3 = T[2]; hdr->T4 = T[3]; hdr->T5 = T[4];
	if (tc->topick == 3) hdr->reply_topic_length = 11;   /* the bytes behind the unterminated topic */

	rtSubscription *sub = (rtSubscription *)guarded(sizeof(*sub));
	rtConnectedClient *cl = (rtConnectedClient *)guarded(sizeof(*cl));
	uint8_t *sendbuf = (uint8_t *)guarded(RTMSG_CLIENT_READ_BUFFER_SIZE);
	rtConnectedClient *sender = (rtConnectedClient *)guarded(sizeof(*sender));
	size_t bl = plen ? plen : 16;
	uint8_t *buff = (uint8_t *)malloc(bl + ROD_GUARD); memset(buff, 0x5A, bl + ROD_GUARD); if (plen) memcpy(buff, payload.data(), plen);
	cl->fd = sv[0]; cl->send_buffer = sendbuf; sub->id = tc->sub; sub->client = cl;
	if (scn == 8) { int s2[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, s2); cl->fd = s2[0]; close(s2[0]); close(s2[1]); }
	if (scn == 13) cl->fd = -1;
	if (scn == 9) close(sv[1]);
	if (scn == 11) { int sb = 2048; setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sb, sizeof sb); fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_NONBLOCK); }
	if (scn == 10) { fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_NONBLOCK); char junk[4096]; memset(junk, 1, sizeof junk); while (send(sv[0], junk, sizeof junk, MSG_NOSIGNAL) > 0) {} }
	if (scn == 4) cl->send_buffer = NULL;
	poison(hdr, sizeof(*hdr)); poison(sub, sizeof(*sub)); poison(cl, sizeof(*cl)); poison(sendbuf, RTMSG_CLIENT_READ_BUFFER_SIZE); poison(sender, sizeof(*sender)); poison(buff, bl);

	rtConnectedClient *sarg = scn == 7 ? NULL : sender;
	rtMessageHeader *harg = scn == 5 ? NULL : hdr;
	const uint8_t *barg = scn == 6 ? NULL : buff;
	rtSubscription *subarg = scn == 2 ? NULL : sub;
	if (scn == 3) sub->client = NULL;
	fm_monitor_calls = 0; fm_printinfo_calls = 0;
	if (scn == 14) fm_g_enable_traffic_monitor = 1;
	rtError rc = fm_rtRouted_ForwardMessage(sarg, harg, barg, tc->n, subarg);
	rtError rc2 = RT_OK;
	if (scn == 15) rc2 = fm_rtRouted_ForwardMessage(sarg, harg, barg, tc->n, subarg);
	fm_g_enable_traffic_monitor = 0;
	unpoison(hdr, sizeof(*hdr)); unpoison(sub, sizeof(*sub)); unpoison(cl, sizeof(*cl)); unpoison(sendbuf, RTMSG_CLIENT_READ_BUFFER_SIZE); unpoison(sender, sizeof(*sender)); unpoison(buff, bl);

	std::vector<unsigned char> wire = (scn == 8 || scn == 13 || scn == 9) ? std::vector<unsigned char>() : drain(sv[1]);
	if (scn == 10) wire.clear();
	std::string et = topic.size() > 255 ? topic.substr(0, 255) : topic, er = rtopic.size() > 255 ? rtopic.substr(0, 255) : rtopic;
	size_t hdrLen = 72 + et.size() + er.size();

	if (scn == 2 || scn == 3 || scn == 4 || scn == 5 || scn == 6 || scn == 16) {
		CHECK(rc != RT_OK, "an invalid argument was not rejected");
		CHECK(wire.empty(), "bytes were written to the socket for an invalid argument");
	}
	else if (scn == 8 || scn == 13) { CHECK(rc == rtErrorFromErrno(EBADF), "an invalid descriptor did not return the EBADF error"); }
	else if (scn == 9) { CHECK(rc == RT_FAIL, "a closed peer did not return RT_FAIL"); CHECK(fm_printinfo_calls == 1, "the client info was not printed after the send failure"); }
	else if (scn == 10) { CHECK(rc == RT_FAIL, "a full non-blocking socket did not return RT_FAIL"); }
	else if (scn == 11) {
		if (rc == RT_OK) CHECK(wire.size() == hdrLen + plen, "RT_OK was returned but only part of the message is on the wire (torn message)");
		else CHECK(wire.empty(), "an error was returned but part of the message is on the wire");
	} else {
		CHECK(rc == RT_OK && rc2 == RT_OK, "forward failed");
		CHECK(fm_monitor_calls == (scn == 14 ? 1 : 0), scn == 14 ? "the traffic monitor was not called once" : "the traffic monitor was called while disabled");
		size_t pos = 0, msgs = scn == 15 ? 2 : 1;
		for (size_t m = 0; m < msgs && ok; m++) {
			CHECK(wire.size() >= pos + 72, "message shorter than a header");
			if (!ok) break;
			rtMessageHeader h; rtMessageHeader_Init(&h);
			CHECK(rtMessageHeader_Decode(&h, wire.data() + pos) == RT_OK, "header does not decode");
			CHECK(h.sequence_number == 77, "sequence number differs");
			CHECK(h.flags == tc->flags, "flags differ");
			CHECK(h.control_data == tc->sub, "control data is not the subscription id");
			CHECK(std::string(h.topic) == et, "topic differs");
			CHECK(std::string(h.reply_topic) == er, "reply topic differs");
			CHECK(h.header_length == hdrLen, "header length differs");
			CHECK(h.T1 == T[0] && h.T2 == T[1] && h.T3 == T[2] && h.T4 == T[3] && h.T5 == T[4], "timestamps differ");
			CHECK(h.payload_length == plen, "the header announces a payload length that differs from the bytes sent");
			if (!ok) break;
			size_t body = pos + h.header_length;
			CHECK(wire.size() >= body + plen, "payload shorter than sent");
			if (ok) CHECK(memcmp(wire.data() + body, payload.data(), plen) == 0, "payload bytes differ");
			pos = body + plen;
		}
		if (ok) CHECK(pos == wire.size(), "extra bytes on the wire");
	}
	printf("    rc=%d rc2=%d wire=%zu bytes\n", (int)rc, (int)rc2, wire.size()); fflush(stdout);
	close(sv[0]); if (scn != 9) close(sv[1]);
	free(hdr); free(sub); free(cl); free(sendbuf); free(sender); free(buff);
	return ok;
}
}

extern "C" void run_all_tests_rtRouted_ForwardMessage(void)
{
	int pass = 0, fail = 0, confirmed = 0;
	const char *only = getenv("FM_ONLY");
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	for (int i = 0; fm_suite[i].test_name != NULL; i++) {
		fm_case_t *test = &fm_suite[i];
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
	printf("rtRouted_ForwardMessage: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, confirmed);
}
