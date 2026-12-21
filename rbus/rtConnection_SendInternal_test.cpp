/*
 * TEST RUNNER: rtConnection_SendInternal_test
 *
 * One end of an AF_UNIX socketpair is the connection's fd; the runner reads the other end after the call and decodes the stream with the real rtMessageHeader_Decode.
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind every exact-size runner object the function reads or writes - the connection struct prefix, the
 * send buffer (allocated at EXACTLY the encoded header length: the encoder must not write one byte more), the payload buffer (sendmsg reads exactly n bytes; ASan checks the iovec),
 * the topic and reply_topic strings. Each guard lies inside its own chunk, so the poison never reaches another object. send_vec[2] is covered by ASan's stack redzone.
 * PASS = the bytes on the wire, the return value and send_buffer_in_use equal the CORRECT behaviour listed in the construct file. SI_ONLY=<name> runs one case.
 */
#define MSG_ROUNDTRIP_TIME 1   /* same as the library and the handler: rtMessageHeader has the T1..T5 fields */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <vector>
#include <string>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include <rtError.h>
#include <rtMessageHeader.h>

namespace {
char why[600];
void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
std::string nameOf(int k, char c) { return k == 0 ? (c == 'T' ? "Device.Topic" : "reply.topic") : k == 2 ? std::string(255, c) : k == 3 ? std::string(256, c) : k == 4 ? std::string(300, c) : std::string(); }
char *mkstr(const std::string &s) { char *p = (char *)malloc(s.size() + 1 + ROD_GUARD); memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1); return p; }
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)

std::vector<unsigned char> drain(int fd)
{
	std::vector<unsigned char> v; unsigned char tmp[65536];
	for (;;) { ssize_t n = recv(fd, tmp, sizeof tmp, MSG_DONTWAIT); if (n <= 0) break; v.insert(v.end(), tmp, tmp + n); }
	return v;
}
struct Obj { void *p; size_t n; };

int run(const si_case_t *tc)
{
	why[0] = 0; int ok = 1; int scn = tc->scn;
	int sv[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
	std::string topicStr = nameOf(tc->topic, 'T'), replyStr = nameOf(tc->reply, 'r');
	if (tc->topic == 2 || tc->topic == 3 || tc->topic == 4) topicStr = nameOf(tc->topic, 'U');
	if (tc->reply == 2 || tc->reply == 3 || tc->reply == 4) replyStr = nameOf(tc->reply, 'V');
	bool topicNull = tc->topic == 1, replyNull = tc->reply == 1;
	size_t tLen = topicNull ? 0 : topicStr.size(), rLen = replyNull ? 0 : replyStr.size();
	size_t tCut = tLen > 255 ? 255 : tLen, rCut = rLen > 255 ? 255 : rLen;
	std::vector<unsigned char> payload((size_t)tc->payload);
	for (size_t i = 0; i < payload.size(); i++) payload[i] = (unsigned char)(i * 7 + 3);
	size_t hdrLen = 72 + tCut + rCut;              /* exact encoded size (MSG_ROUNDTRIP_TIME build: 72 + strlen(topic) + strlen(reply)) */
	std::vector<Obj> pois;
	struct _rtConnection *con = (struct _rtConnection *)malloc(sizeof(*con) + ROD_GUARD); memset(con, 0, sizeof(*con) + ROD_GUARD);
	con->fd = sv[0];
	con->send_buffer = (uint8_t *)malloc(hdrLen + ROD_GUARD); memset(con->send_buffer, 0x5A, hdrLen + ROD_GUARD);
	uint8_t *buff = tc->payload ? (uint8_t *)malloc(payload.size() + ROD_GUARD) : NULL; if (buff) { memset(buff, 0x5A, payload.size() + ROD_GUARD); memcpy(buff, payload.data(), payload.size()); }
	char *topic = topicNull ? NULL : mkstr(topicStr), *reply = replyNull ? NULL : mkstr(replyStr);
	if (scn == 7) {
		int sb = 2048; setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sb, sizeof sb);
		fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_NONBLOCK);
	}
	if (scn == 3) close(sv[1]);
	if (scn == 4) con->fd = -1;
	if (scn == 5) con->send_buffer_in_use = 1;
	pois.push_back({con, sizeof(*con)}); pois.push_back({con->send_buffer, hdrLen}); if (buff) pois.push_back({buff, payload.size()});
	if (topic) pois.push_back({topic, tLen + 1}); if (reply) pois.push_back({reply, rLen + 1});
	for (auto &o : pois) gp(o.p, o.n, true);
	rtConnection arg = scn == 2 ? NULL : con;

	rtError rc = rtConnection_SendInternal(arg, buff, (uint32_t)payload.size(), topic, reply, (int)tc->flags, tc->seq, scn == 9 ? 111 : 0, scn == 9 ? 222 : 0, scn == 9 ? 333 : 0);
	rtError rc2 = RT_OK;
	if (scn == 6) rc2 = rtConnection_SendInternal(arg, buff, (uint32_t)payload.size(), topic, reply, (int)tc->flags, tc->seq + 1, 0, 0, 0);
	for (auto &o : pois) gp(o.p, o.n, false);

	std::vector<unsigned char> wire = scn == 3 || scn == 4 || scn == 2 ? std::vector<unsigned char>() : drain(sv[1]);
	int inUse = con->send_buffer_in_use;
	/* ---- reference ---- */
	if (scn == 2) { CHECK(rc == rtErrorFromErrno(EINVAL), "NULL connection did not return EINVAL"); }
	else if (scn == 3) { CHECK(rc == RT_NO_CONNECTION, "a closed peer (EPIPE) did not return RT_NO_CONNECTION"); CHECK(inUse == 0, "send_buffer_in_use left set"); }
	else if (scn == 4) { CHECK(rc == rtErrorFromErrno(EBADF) && rc != RT_OK, "fd -1 did not return an error"); CHECK(inUse == 0, "send_buffer_in_use left set"); }
	else if (scn == 7) {
		/* a partial send must not leave a torn message behind an error */
		if (rc != RT_OK) CHECK(wire.empty(), "an error was returned but a partial message (header + part of the payload) is on the wire");
		else CHECK(wire.size() == hdrLen + payload.size(), "RT_OK but the message is not complete on the wire");
		CHECK(inUse == 0, "send_buffer_in_use left set");
	} else {
		bool spec = tc->topic == 3 || tc->topic == 4 || tc->reply == 4;
		size_t msgs = scn == 6 ? 2 : 1;
		if (spec && rc != RT_OK) { CHECK(wire.empty(), "rejected message left bytes on the wire"); }
		else {
			CHECK(rc == RT_OK && rc2 == RT_OK, "send failed");
			size_t pos = 0;
			for (size_t m = 0; m < msgs && ok; m++) {
				if (wire.size() < pos + 72) { CHECK(0, "message shorter than a header"); break; }
				rtMessageHeader h; rtMessageHeader_Init(&h);
				CHECK(rtMessageHeader_Decode(&h, wire.data() + pos) == RT_OK, "header does not decode");
				size_t wantTopic = spec ? tLen : tCut, wantReply = spec ? rLen : rCut;   /* spec rows: the full name must arrive */
				CHECK(std::string(h.topic) == (topicNull ? std::string() : topicStr.substr(0, wantTopic)), "topic on the wire differs (cut or changed)");
				CHECK(std::string(h.reply_topic) == (replyNull ? std::string() : replyStr.substr(0, wantReply)), "reply_topic on the wire differs (cut or changed)");
				CHECK(h.sequence_number == tc->seq + (uint32_t)m, "sequence number differs");
				CHECK(h.flags == tc->flags, "flags differ");
				CHECK(h.payload_length == payload.size(), "payload length differs");
				if (tc->flags & 0x02) { CHECK(h.T1 == (scn == 9 ? 111u : 0u) && h.T2 == (scn == 9 ? 222u : 0u) && h.T3 == (scn == 9 ? 333u : 0u), "T1..T3 of a response differ from the arguments"); CHECK(h.T4 != 0, "T4 of a response not set"); }
				else if (tc->flags & 0x01) CHECK(h.T1 != 0, "T1 of a request not set");
				if (!ok) break;
				size_t body = pos + h.header_length;
				CHECK(wire.size() >= body + payload.size(), "payload shorter than announced");
				if (ok && payload.size()) CHECK(memcmp(wire.data() + body, payload.data(), payload.size()) == 0, "payload bytes differ");
				pos = body + payload.size();
			}
			if (ok) CHECK(pos == wire.size(), "extra bytes on the wire after the message(s)");
		}
		CHECK(inUse == 0, "send_buffer_in_use left set");
	}
	printf("    rc=%d rc2=%d wire=%zu bytes in_use=%d\n", (int)rc, (int)rc2, wire.size(), inUse); fflush(stdout);
	close(sv[0]); if (scn != 3) close(sv[1]);
	free(con->send_buffer); free(con); free(buff); free(topic); free(reply);
	return ok;
}
}

extern "C" void run_all_tests_rtConnection_SendInternal(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("SI_ONLY");
	for (int i = 0; si_suite[i].test_name != NULL; i++) {
		si_case_t *test = &si_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rtConnection_SendInternal: %d cases, %d passed, %d failed (0 crash cases confirmed)\n", pass + fail, pass, fail);
}
