/*
 * TEST RUNNER: rtConnection_ConnectAndRegister_test
 *
 * Creates real listening sockets (AF_UNIX path in /tmp, AF_INET 127.0.0.1 port 0), fills a struct _cr_conn (cr_conn.h) as the row says, calls cr_rtConnection_ConnectAndRegister and checks, with an
 * independent model: the return code, con->fd (connected to the listener: getpeername), the local endpoint family, reconnect_in_progress, that the old connection was closed (EOF on the accepted old
 * socket) and the new one is alive, how many connections the listener accepted, and the subscribe messages the function sent for the restored listeners (order, topic, add, expression, route id).
 * Poison (here, never in the handler): the connection is an exact-size heap object (sizeof(struct _cr_conn) bytes) with ROD_GUARD bytes behind it inside the same chunk, poisoned from the end of the
 * struct; every listener expression is an exact-size heap string with ROD_GUARD bytes behind its NUL poisoned from NUL + 1. The function's own arrays (remote_addr, local_addr, tbuff1..3) are stack arrays
 * covered by ASan redzones.
 * crash_* rows run LAST and UNFORKED; FORK_CRASH=1 forks them and prints "CRASH CONFIRMED". CR_ONLY=<name> runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <vector>
#include <string>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include "cr_conn.h"
#include <rtError.h>

namespace {
char why[500];
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)
int seq = 0;

struct Clearer { volatile int *flag; };
void *clearLater(void *p) { usleep(300000); *((Clearer *)p)->flag = 0; return NULL; }

double now_s() { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

std::vector<int> acceptAll(int lfd)
{
	std::vector<int> v;
	if (lfd < 0) return v;
	for (;;) { int c = accept4(lfd, NULL, NULL, SOCK_NONBLOCK); if (c < 0) break; v.push_back(c); }
	return v;
}

int run(const cr_case_t *tc)
{
	why[0] = 0; int ok = 1;
	cr_sent_count = 0;
	char path[200] = ""; int lfd = -1; int port = 0;
	int family = AF_UNIX;
	if (tc->kind == 1 || tc->kind == 3 || tc->kind == 7) snprintf(path, sizeof path, "/tmp/cr_%d_%d.sock", (int)getpid(), ++seq);
	if (tc->kind == 6) { snprintf(path, sizeof path, "/tmp/cr_%d_%d_", (int)getpid(), ++seq); size_t l = strlen(path); while (l < 99 - 5) path[l++] = 'p'; strcpy(path + l, ".sock"); }
	struct sockaddr_storage ep; memset(&ep, 0, sizeof ep);
	if (tc->kind == 1 || tc->kind == 6 || tc->kind == 7) {
		lfd = socket(AF_UNIX, SOCK_STREAM, 0); struct sockaddr_un un; memset(&un, 0, sizeof un); un.sun_family = AF_UNIX; strcpy(un.sun_path, path);
		unlink(path); bind(lfd, (struct sockaddr *)&un, sizeof un); listen(lfd, 16); fcntl(lfd, F_SETFL, O_NONBLOCK);
	}
	if (tc->kind == 2 || tc->kind == 4) {
		family = AF_INET; int s = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		bind(s, (struct sockaddr *)&a, sizeof a); socklen_t l = sizeof a; getsockname(s, (struct sockaddr *)&a, &l); port = ntohs(a.sin_port);
		if (tc->kind == 2) { listen(s, 16); fcntl(s, F_SETFL, O_NONBLOCK); lfd = s; } else close(s);
	}
	if (tc->kind == 5) family = AF_UNSPEC;
	if (family == AF_UNIX && tc->kind != 5) { struct sockaddr_un *un = (struct sockaddr_un *)&ep; un->sun_family = AF_UNIX; strcpy(un->sun_path, path); }
	if (family == AF_INET) { struct sockaddr_in *a = (struct sockaddr_in *)&ep; a->sin_family = AF_INET; a->sin_addr.s_addr = htonl(INADDR_LOOPBACK); a->sin_port = htons((uint16_t)port); }

	size_t csz = sizeof(struct _cr_conn);
	struct _cr_conn *con = (struct _cr_conn *)malloc(csz + ROD_GUARD); memset(con, 0, csz + ROD_GUARD);
	pthread_mutex_init(&con->mutex, NULL); pthread_mutex_init(&con->reconnect_mutex, NULL);
	con->fd = -1; con->remote_endpoint = ep; con->max_retries = tc->retries; con->start_time.tv_sec = 1;
	con->reconnect_time.tv_sec = 1000;
	std::vector<char *> exprs; std::vector<int> used; std::vector<int> expectedIdx;
	if (tc->nlisten > 0) {
		int step = 128 / tc->nlisten;
		for (int k = 0; k < tc->nlisten; k++) {
			int idx = k * step; used.push_back(idx);
			char e[40]; snprintf(e, sizeof e, "Device.Foo.%d", k);
			char *p = (char *)malloc(strlen(e) + 1 + ROD_GUARD); memset(p, 0x5A, strlen(e) + 1 + ROD_GUARD); memcpy(p, e, strlen(e) + 1);
			exprs.push_back(p);
			con->listeners[idx].in_use = 1; con->listeners[idx].subscription_id = 20000 + k; con->listeners[idx].expression = (k == tc->nullexpr) ? NULL : p;
			if (k != tc->nullexpr) expectedIdx.push_back(k);
		}
	}
	for (char *p : exprs) __asan_poison_memory_region(p + strlen(p) + 1, ROD_GUARD);

	int oldfd = -1; int oldPeer = -1;
	if (!tc->first && tc->kind != 5) {
		if (tc->kind == 7) { /* connect first, then the listener disappears */ }
		int s = socket(family, SOCK_STREAM, 0);
		if (connect(s, (struct sockaddr *)&ep, family == AF_UNIX ? sizeof(struct sockaddr_un) : sizeof(struct sockaddr_in)) != 0) { snprintf(why, sizeof why, "runner could not connect the old socket: %s", strerror(errno)); ok = 0; }
		oldfd = s; con->fd = s;
		if (tc->scn == 2) { int hi = dup2(s, 900); close(s); oldfd = hi; con->fd = hi; }
		if (ok && tc->kind == 7) { oldPeer = 0; }
	}
	if (!tc->first && tc->kind == 5) { oldfd = socket(AF_INET, SOCK_STREAM, 0); con->fd = oldfd; }
	std::vector<int> acc1 = acceptAll(lfd);   /* the old connection */
	if (tc->kind == 7) { close(lfd); unlink(path); lfd = -1; }
	(void)oldPeer;

	rtTime_t rtime = {2000, 0};
	rtTime_t *rarg = &rtime;
	if (tc->rt == 1) rtime.tv_sec = 500; if (tc->rt == 3) rtime.tv_sec = 1000; if (tc->rt == 2) rarg = NULL;
	if (tc->inprog) con->reconnect_in_progress = 1;
	pthread_t th; Clearer cl = {&con->reconnect_in_progress}; if (tc->inprog) pthread_create(&th, NULL, clearLater, &cl);
	struct rlimit oldlim; if (tc->scn == 2) { getrlimit(RLIMIT_NOFILE, &oldlim); int t = dup(0); close(t); struct rlimit nl = oldlim; nl.rlim_cur = t; setrlimit(RLIMIT_NOFILE, &nl); }

	__asan_poison_memory_region((char *)con + csz, ROD_GUARD);
	double t0 = now_s();
	struct _cr_conn *arg = tc->scn == 1 ? NULL : con;
	rtError rc = cr_rtConnection_ConnectAndRegister(arg, rarg);
	double el = now_s() - t0;
	__asan_unpoison_memory_region((char *)con + csz, ROD_GUARD);
	for (char *p : exprs) __asan_unpoison_memory_region(p + strlen(p) + 1, ROD_GUARD);
	if (tc->scn == 2) setrlimit(RLIMIT_NOFILE, &oldlim);
	if (tc->inprog) pthread_join(th, NULL);

	std::vector<int> acc2 = acceptAll(lfd);
	bool connected = false; int pfd = con->fd;
	if (pfd >= 0) { struct sockaddr_storage pa; socklen_t pl = sizeof pa; connected = getpeername(pfd, (struct sockaddr *)&pa, &pl) == 0; }
	char msg[300];

	if (tc->scn == 1) { CHECK(rc == rtErrorFromErrno(EINVAL), "a NULL connection did not return EINVAL"); }
	else if (tc->kind == 5) { CHECK(rc != RT_OK, "an unusable endpoint family was not rejected"); CHECK(con->reconnect_in_progress == 0, "reconnect_in_progress stayed set"); }
	else if (tc->scn == 2) {
		CHECK(rc == rtErrorFromErrno(EMFILE), "socket() failure did not return EMFILE");
		CHECK(con->reconnect_in_progress == 0, "reconnect_in_progress stayed set after socket() failed (waiting threads wait forever)");
	}
	else if (tc->kind == 3 && tc->retries == 0) {
		CHECK(rc == RT_NO_CONNECTION, "with max_retries 0 no connection was attempted but RT_OK was returned");
	}
	else if (tc->kind == 3 || tc->kind == 4 || tc->kind == 7) {
		CHECK(rc == RT_NO_CONNECTION, "no listener: RT_NO_CONNECTION expected");
		CHECK(con->reconnect_in_progress == 0, "reconnect_in_progress stayed set after a failed connect");
		CHECK(el >= 0.9, "the connect was not retried after a 1 s sleep");
		CHECK(cr_sent_count == 0, "subscribe messages were sent without a connection");
	}
	else {
		CHECK(rc == RT_OK, "ConnectAndRegister did not return RT_OK");
		bool reconnects = tc->first || tc->rt == 0 || tc->rt == 2;
		if (tc->inprog) { CHECK(el >= 0.2, "did not wait for the other thread"); CHECK(con->fd == oldfd, "fd changed although another thread was reconnecting"); CHECK(acc2.empty(), "an extra connection was made"); CHECK(cr_sent_count == 0, "messages sent by a waiting caller"); }
		else if (!reconnects) {
			CHECK(con->fd == oldfd, "fd changed for an already done reconnect");
			CHECK(acc2.empty(), "an extra connection was made for an already done reconnect");
			CHECK(cr_sent_count == 0, "messages sent for an already done reconnect");
			if (ok) { char b; ssize_t n = recv(acc1[0], &b, 1, MSG_DONTWAIT); CHECK(n < 0 && errno == EAGAIN, "the old connection was closed"); }
		} else {
			CHECK(connected, "the connection is not connected to the listener");
			CHECK(con->reconnect_in_progress == 0, "reconnect_in_progress stayed set");
			CHECK(con->local_endpoint.ss_family == (sa_family_t)family, "local endpoint family differs");
			if (family == AF_INET && ok) { struct sockaddr_in pa; socklen_t pl = sizeof pa; getpeername(con->fd, (struct sockaddr *)&pa, &pl); CHECK(ntohs(pa.sin_port) == port, "connected to a different port"); }
			size_t expectAcc = tc->first ? 1 : 1;   /* acc2 holds only the new connection */
			CHECK(acc2.size() == expectAcc, "number of new connections differs");
			if (!tc->first && ok) { char b; ssize_t n = recv(acc1[0], &b, 1, MSG_DONTWAIT); CHECK(n == 0, "the old connection was not closed"); }
			if (ok && !acc2.empty()) { char b; ssize_t n = recv(acc2[0], &b, 1, MSG_DONTWAIT); CHECK(n < 0 && errno == EAGAIN, "the new connection is not alive"); }
			size_t want = tc->first ? 0 : expectedIdx.size();
			snprintf(msg, sizeof msg, "number of subscribe messages differs: got %d expected %zu", cr_sent_count, want);
			CHECK((size_t)cr_sent_count == want, msg);
			for (size_t m = 0; m < want && ok && (int)m < cr_sent_count; m++) {
				int k = expectedIdx[m]; char e[40]; snprintf(e, sizeof e, "Device.Foo.%d", k);
				CHECK(strcmp(cr_sent_topic[m], "_RTROUTED.INBOX.SUBSCRIBE") == 0, "subscribe topic differs");
				CHECK(cr_sent_add[m] == 1, "add flag differs");
				CHECK(strcmp(cr_sent_expr[m], e) == 0, "expression differs or order wrong");
				CHECK(cr_sent_id[m] == 20000 + k, "route id differs");
			}
		}
	}
	printf("    rc=%d fd=%d connected=%d sent=%d elapsed=%.2fs inprog=%d\n", rc, con->fd, (int)connected, cr_sent_count, el, con->reconnect_in_progress); fflush(stdout);
	if (con->fd >= 0 && con->fd != oldfd) close(con->fd); if (oldfd >= 0) close(oldfd);
	for (int f : acc1) close(f); for (int f : acc2) close(f);
	if (lfd >= 0) close(lfd); if (path[0]) unlink(path);
	for (char *p : exprs) free(p);
	pthread_mutex_destroy(&con->mutex); pthread_mutex_destroy(&con->reconnect_mutex);
	free(con);
	return ok;
}
}

extern "C" void run_all_tests_rtConnection_ConnectAndRegister(void)
{
	int pass = 0, fail = 0, confirmed = 0;
	const char *only = getenv("CR_ONLY");
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	for (int i = 0; cr_suite[i].test_name != NULL; i++) {
		cr_case_t *test = &cr_suite[i];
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
	printf("rtConnection_ConnectAndRegister: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, confirmed);
}
