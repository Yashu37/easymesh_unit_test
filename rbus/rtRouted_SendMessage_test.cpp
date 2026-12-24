/*
 * TEST RUNNER: rtRouted_SendMessage_test
 *
 * Builds a routing tree (the real rtRoutingTree code) with one rtRouteEntry / rtSubscription / rtConnectedClient per destination, each client on its own non-blocking socketpair, builds the request header
 * and the rtMessage of the row, calls sm_rtRouted_SendMessage and then reads every destination socket: the bytes must be one header (rtMessageHeader_Decode: topic, reply_topic, sequence number, flags,
 * control_data = that destination's subscription id, payload_length) followed by the serialised payload. The runner also checks the return code, the number of rtRouted_PrintClientInfo calls and that
 * request_hdr->payload_length was set. The expectation is computed here, per row, not taken from the function.
 * Poison (here, never in the handler): the request header, every rtConnectedClient, rtSubscription and rtRouteEntry is an exact-size heap object with ROD_GUARD bytes behind it inside the same chunk, poisoned from
 * the end of the struct while the function runs; every client send_buffer is an exact RTMSG_CLIENT_READ_BUFFER_SIZE heap block (ASan redzone); send_vec is the function's own stack array (redzones).
 * crash_* rows run LAST and UNFORKED; FORK_CRASH=1 forks them and prints "CRASH CONFIRMED". SM_ONLY=<name> runs one case.
 */
#define MSG_ROUNDTRIP_TIME 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <string>
#include <vector>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include <rtError.h>
#include <rtMessage.h>
#include <rtMessageHeader.h>
#include <rtrouteBase.h>
#include <rtRoutingTree.h>

extern "C" rtError sm_rtRouted_SendMessage(rtMessageHeader* request_hdr, rtMessage message, rtConnectedClient* skipClient);
extern rtRoutingTree sm_gRoutingTree;

namespace {
char why[700];
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)

struct Alloc { std::vector<void *> blocks; std::vector<std::pair<char *, size_t> > poisoned; };
void *objAlloc(Alloc &a, size_t sz)
{
	char *p = (char *)malloc(sz + ROD_GUARD); memset(p, 0, sz + ROD_GUARD);
	a.blocks.push_back(p); a.poisoned.push_back(std::make_pair(p + sz, (size_t)ROD_GUARD)); return p;
}

struct Dest { int id; rtConnectedClient *c; rtRouteEntry *r; rtSubscription *s; int fds[2]; bool expect; bool filled; };

Dest *addDest(Alloc &a, std::vector<Dest *> &ds, const char *expr, int id, bool nullSendBuf = false)
{
	Dest *d = new Dest(); d->id = id; d->expect = true; d->filled = false;
	socketpair(AF_UNIX, SOCK_STREAM, 0, d->fds);
	fcntl(d->fds[0], F_SETFL, fcntl(d->fds[0], F_GETFL) | O_NONBLOCK);
	d->c = (rtConnectedClient *)objAlloc(a, sizeof(rtConnectedClient)); d->c->fd = d->fds[0];
	d->c->send_buffer = nullSendBuf ? NULL : (uint8_t *)malloc(RTMSG_CLIENT_READ_BUFFER_SIZE);
	if (d->c->send_buffer) a.blocks.push_back(d->c->send_buffer);
	d->s = (rtSubscription *)objAlloc(a, sizeof(rtSubscription)); d->s->id = (uint32_t)id; d->s->client = d->c;
	d->r = (rtRouteEntry *)objAlloc(a, sizeof(rtRouteEntry)); d->r->subscription = d->s; snprintf(d->r->expression, sizeof(d->r->expression), "%.100s", expr);
	rtRoutingTree_AddTopicRoute(sm_gRoutingTree, expr, d->r, 0);
	ds.push_back(d); return d;
}

std::string recvAll(int fd)
{
	std::string out; char b[65536];
	for (;;) { ssize_t n = recv(fd, b, sizeof b, MSG_DONTWAIT); if (n <= 0) break; out.append(b, (size_t)n); }
	return out;
}

int run(const sm_case_t *tc)
{
	why[0] = 0; int ok = 1;
	Alloc a; std::vector<Dest *> ds;
	rtRoutingTree_Create(&sm_gRoutingTree);
	sm_print_calls = 0;
	std::string topic = "Device.A.B";
	int kind = tc->kind;
	rtError wantRet = RT_OK; int wantDumps = 0; bool wantPartial = false; bool useSkip = false; Dest *skipD = NULL;

	switch (kind) {
	case 1: case 22: addDest(a, ds, topic.c_str(), 11); break;
	case 2: addDest(a, ds, topic.c_str(), 11); addDest(a, ds, topic.c_str(), 12); break;
	case 3: addDest(a, ds, topic.c_str(), 11); useSkip = true; skipD = ds[0]; ds[0]->expect = false; break;
	case 4: addDest(a, ds, topic.c_str(), 11); addDest(a, ds, topic.c_str(), 12); useSkip = true; skipD = ds[0]; ds[0]->expect = false; break;
	case 5: wantRet = RT_FAIL; break;
	case 6: topic = "_RTROUTED.ADVISORY"; break;
	case 7: { Dest *d = addDest(a, ds, topic.c_str(), 11); d->r->subscription = NULL; d->expect = false; wantRet = RT_FAIL; break; }
	case 8: { Dest *d = addDest(a, ds, topic.c_str(), 11); d->s->client = NULL; d->expect = false; wantRet = RT_FAIL; break; }
	case 9: { Dest *d = addDest(a, ds, topic.c_str(), 11); close(d->fds[0]); d->fds[0] = -1; d->expect = false; wantRet = rtErrorFromErrno(EBADF); break; }
	case 10: { Dest *d = addDest(a, ds, topic.c_str(), 11); close(d->fds[1]); d->fds[1] = -1; d->expect = false; wantRet = RT_FAIL; wantDumps = 1; break; }
	case 11: case 12: {
		Dest *d = addDest(a, ds, topic.c_str(), 11); d->expect = false; wantRet = RT_FAIL; wantDumps = 1;
		int small = 4096; setsockopt(d->fds[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
		char junk[4096]; memset(junk, 'j', sizeof junk); while (send(d->fds[0], junk, sizeof junk, MSG_DONTWAIT) > 0) {}
		d->filled = true;   /* the runner's own filler bytes sit in this socket: its content is not checked */
		if (kind == 12) { Dest *o = addDest(a, ds, "Device.Other", 12); o->expect = false; useSkip = true; skipD = o; wantDumps = 2; }
		break; }
	case 13: { Dest *d = addDest(a, ds, topic.c_str(), 11); int small = 4096; setsockopt(d->fds[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof small); wantPartial = true; wantRet = RT_FAIL; break; }
	case 14: topic = "Device.Table"; addDest(a, ds, "Device.Table.{i}", 11); break;
	case 15: topic = "Device.P."; addDest(a, ds, "Device.P.X", 11); addDest(a, ds, "Device.P.Y", 12); break;
	case 16: { std::string e; for (int i = 0; i < tc->a; i++) { if (i) e += "."; e += "t" + std::to_string(i); } topic = e;
		if (tc->a <= 32) addDest(a, ds, topic.c_str(), 11); else wantRet = RT_FAIL; break; }
	case 17: topic = std::string((size_t)tc->a, 'q'); addDest(a, ds, topic.c_str(), 11); break;
	case 18: topic = ""; addDest(a, ds, "Device.A.B", 11); ds[0]->expect = false; wantRet = RT_FAIL; break;
	case 19: topic = "Device.A"; addDest(a, ds, "Device.A.B", 11); ds[0]->expect = false; wantRet = RT_FAIL; break;
	case 20: { addDest(a, ds, topic.c_str(), 11); Dest *d = addDest(a, ds, topic.c_str(), 12); addDest(a, ds, topic.c_str(), 13); close(d->fds[0]); d->fds[0] = -1; d->expect = false; wantRet = (rtError)-1; break; }
	case 21: { Dest *d = addDest(a, ds, topic.c_str(), 11); addDest(a, ds, topic.c_str(), 12); addDest(a, ds, topic.c_str(), 13); close(d->fds[1]); d->fds[1] = -1; d->expect = false; wantRet = RT_FAIL; wantDumps = 1; break; }
	case 30: addDest(a, ds, topic.c_str(), 11); ds[0]->expect = false; wantRet = RT_ERROR_INVALID_ARG; break;     /* only reached by a fixed copy: the original aborts */
	case 31: addDest(a, ds, topic.c_str(), 11); break;
	case 32: addDest(a, ds, topic.c_str(), 11, true); ds[0]->expect = false; wantRet = RT_FAIL; break;       /* a destination without send_buffer is not a usable destination */
	case 33: addDest(a, ds, topic.c_str(), 11); ds[0]->expect = false; wantRet = RT_ERROR_INVALID_ARG; break; /* an unterminated topic is rejected */
	}
	if (kind == 6) wantRet = RT_OK;

	/* request header (exact size + guard) */
	size_t hsz = sizeof(rtMessageHeader);
	rtMessageHeader *h = (rtMessageHeader *)objAlloc(a, hsz);
	if (kind == 33) memset(h, 0x41, hsz);
	else { h->version = RTMSG_HEADER_VERSION; h->sequence_number = 77; h->flags = rtMessageFlags_Request;
		snprintf(h->topic, sizeof(h->topic), "%s", topic.c_str()); h->topic_length = (uint32_t)strlen(h->topic);
		snprintf(h->reply_topic, sizeof(h->reply_topic), "%s", "reply.inbox"); h->reply_topic_length = (uint32_t)strlen(h->reply_topic); }

	rtMessage msg; rtMessage_Create(&msg);
	size_t textLen = (kind == 1 || kind == 22 || kind == 13) ? (size_t)tc->a : 8;
	rtMessage_SetString(msg, "k", std::string(textLen, 'p').c_str());
	uint8_t *want = NULL; uint32_t wantN = 0; rtMessage_ToByteArray(msg, &want, &wantN);
	if (kind == 31) { rtMessage_FreeByteArray(want); want = NULL; wantN = 0; }   /* a NULL message serialises to nothing: header only, payload_length 0 */

	rtConnectedClient *skip = useSkip ? skipD->c : NULL;
	for (size_t i = 0; i < a.poisoned.size(); i++) __asan_poison_memory_region(a.poisoned[i].first, a.poisoned[i].second);
	rtError ret = sm_rtRouted_SendMessage(kind == 30 ? NULL : h, kind == 31 ? NULL : msg, skip);
	for (size_t i = 0; i < a.poisoned.size(); i++) __asan_unpoison_memory_region(a.poisoned[i].first, a.poisoned[i].second);

	if (kind == 20) CHECK(ret != RT_OK, "a failed destination was not reported");
	else CHECK(ret == wantRet, (std::string("return code ") + std::to_string((int)ret) + ", expected " + std::to_string((int)wantRet)).c_str());
	CHECK(sm_print_calls == wantDumps, (std::string("rtRouted_PrintClientInfo called ") + std::to_string(sm_print_calls) + " times, expected " + std::to_string(wantDumps)).c_str());
	CHECK(h->payload_length == wantN || kind == 30 || kind == 33, "request_hdr->payload_length was not set to the serialised size");

	for (size_t i = 0; i < ds.size(); i++) {
		Dest *d = ds[i];
		if (d->fds[1] < 0 || d->filled) continue;
		std::string got = recvAll(d->fds[1]);
		if (!d->expect) { CHECK(got.empty(), (std::string("destination ") + std::to_string(d->id) + " received " + std::to_string(got.size()) + " bytes, expected none").c_str()); continue; }
		if (kind == 13) { CHECK(got.size() < (size_t)wantN, "the whole payload fitted into the socket buffer (test setup)"); continue; }
		CHECK(got.size() >= 6, (std::string("destination ") + std::to_string(d->id) + " received too little").c_str());
		if (got.size() < 6) continue;
		rtMessageHeader dec; memset(&dec, 0, sizeof dec);
		size_t hl = ((size_t)(uint8_t)got[4] << 8) | (uint8_t)got[5];
		CHECK(got.size() == hl + wantN, (std::string("destination ") + std::to_string(d->id) + ": received " + std::to_string(got.size()) + " bytes, expected " + std::to_string(hl + wantN)).c_str());
		if (got.size() < hl) continue;
		rtMessageHeader_Decode(&dec, (const uint8_t *)got.data());
		CHECK(std::string(dec.topic) == topic, "decoded topic differs");
		CHECK(std::string(dec.reply_topic) == "reply.inbox", "decoded reply_topic differs");
		CHECK(dec.sequence_number == 77, "decoded sequence number differs");
		CHECK(dec.flags == (uint32_t)rtMessageFlags_Request, "decoded flags differ");
		CHECK(dec.control_data == (uint32_t)d->id, (std::string("control_data ") + std::to_string(dec.control_data) + " is not the subscription id " + std::to_string(d->id)).c_str());
		CHECK(dec.payload_length == wantN, "decoded payload_length differs");
		CHECK(got.size() >= hl && got.size() - hl == wantN && (wantN == 0 || memcmp(got.data() + hl, want, wantN) == 0), "payload bytes differ");
	}
	printf("    ret=%d dumps=%d destinations=%zu\n", (int)ret, sm_print_calls, ds.size()); fflush(stdout);

	if (want) rtMessage_FreeByteArray(want);
	rtMessage_Release(msg);
	rtRoutingTree_Destroy(sm_gRoutingTree);
	for (size_t i = 0; i < ds.size(); i++) { if (ds[i]->fds[0] >= 0) close(ds[i]->fds[0]); if (ds[i]->fds[1] >= 0) close(ds[i]->fds[1]); delete ds[i]; }
	for (size_t i = 0; i < a.blocks.size(); i++) free(a.blocks[i]);
	(void)wantPartial;
	return ok;
}
}

extern "C" void run_all_tests_rtRouted_SendMessage(void)
{
	int pass = 0, fail = 0, confirmed = 0;
	const char *only = getenv("SM_ONLY");
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	for (int i = 0; sm_suite[i].test_name != NULL; i++) {
		sm_case_t *test = &sm_suite[i];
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
	printf("rtRouted_SendMessage: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, confirmed);
}
