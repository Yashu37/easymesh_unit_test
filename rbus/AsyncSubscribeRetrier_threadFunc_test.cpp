/*
 * TEST RUNNER: AsyncSubscribeRetrier_threadFunc_test
 *
 * Every case starts the worker on a real pthread (through a wrapper that sets a "done" flag) over the retrier struct of the handler file, with runner-built queue items (the real rtList).
 * Poisoned (here, never in the handler): ROD_GUARD bytes right behind every AsyncSubscription_t, allocated with the guard inside the same chunk so the poison cannot reach another
 * object; it is armed before the thread starts and lifted after the thread has ended, so every read by the worker is checked. tbuff[200] is covered by ASan's stack redzone.
 * PASS = the observed behaviour equals the CORRECT one listed in the construct file. A worker that does not end within 5 s of "isRunning = 0 + signal" is a failure (hang). TF_ONLY=<name>
 * runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <atomic>
#include <sanitizer/asan_interface.h>
#include "common.h"

namespace {
char why[500];
std::atomic<int> done;
std::vector<AsyncSubscription_t *> made;
void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
void *wrapper(void *) { AsyncSubscribeRetrier_threadFunc(NULL); done = 1; return NULL; }
void ms(int n) { usleep((useconds_t)n * 1000); }
tf_retrier_t *R() { return harness_tf_retrier(); }
void LOCKQ() { pthread_mutex_lock(&R()->mutexQueue); }
void UNLOCKQ() { pthread_mutex_unlock(&R()->mutexQueue); }
size_t qsize() { size_t n = 0; rtList_GetSize(R()->items, &n); return n; }

void addItem(long off_ms, int kind = 0)
{
	AsyncSubscription_t *s = (AsyncSubscription_t *)malloc(sizeof(*s) + ROD_GUARD); memset(s, 0, sizeof(*s) + ROD_GUARD);
	timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
	if (kind == 6) { t.tv_sec = 0; t.tv_nsec = 0; }
	else { long long m = off_ms; t.tv_sec += m / 1000; t.tv_nsec += (m % 1000) * 1000000; if (t.tv_nsec >= 1000000000) { t.tv_sec++; t.tv_nsec -= 1000000000; } if (t.tv_nsec < 0) { t.tv_sec--; t.tv_nsec += 1000000000; } }
	s->nextRetryTime = t; made.push_back(s);
	rtList_PushBack(R()->items, s, NULL);
	gp(s, sizeof(*s), true);
}
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)

int run(const tf_case_t *tc)
{
	tf_retrier_t *r = R();
	if (!r->items) {
		pthread_mutexattr_t ma; pthread_condattr_t ca;
		pthread_mutexattr_init(&ma); pthread_mutexattr_settype(&ma, PTHREAD_MUTEX_ERRORCHECK); pthread_mutex_init(&r->mutexQueue, &ma); pthread_mutexattr_destroy(&ma);
		pthread_condattr_init(&ca); pthread_condattr_setclock(&ca, CLOCK_MONOTONIC); pthread_cond_init(&r->condItemAdded, &ca); pthread_cond_init(&r->condItemDone, &ca); pthread_condattr_destroy(&ca);
	}
	if (r->items) rtList_Destroy(r->items, NULL);
	rtList_Create(&r->items);
	r->isRunning = 1; r->stopping = 0; r->stopWhenIdle = 0; tf_sends = 0; tf_send_mode = 0; tf_sent_locked = 0; done = 0; made.clear();
	why[0] = 0; int ok = 1; bool joined = false, detached = false;
	int scn = tc->scn;
	switch (scn) {
	case 1: r->isRunning = 0; break;
	case 3: addItem(-1000); break;
	case 4: addItem(-1000); addItem(-2000); addItem(-3000); break;
	case 5: addItem(300); break;
	case 7: r->stopWhenIdle = 1; break;
	case 8: r->stopWhenIdle = 1; addItem(30000); break;
	case 9: r->stopWhenIdle = 1; r->stopping = 1; break;
	case 10: r->stopWhenIdle = 1; addItem(-1000); break;
	case 11: addItem(200); addItem(400); break;
	case 13: tf_send_mode = 1; addItem(-1000); break;
	case 14: tf_send_mode = 1; r->stopWhenIdle = 1; addItem(-1000); break;
	case 15: addItem(0, 6); break;
	case 16: addItem(120000); break;
	}
	pthread_t th; pthread_create(&th, NULL, wrapper, NULL);
	switch (scn) {
	case 1: ms(200); CHECK(done == 1, "worker with isRunning = 0 did not return"); CHECK(tf_sends == 0, "sent with isRunning = 0"); joined = true; pthread_join(th, NULL); break;
	case 2: case 18: ms(200); CHECK(done == 0, "worker left the loop on its own"); CHECK(tf_sends == 0, "sent with an empty queue"); break;
	case 3: ms(300); CHECK(tf_sends == 1, "one due item: send rounds != 1"); CHECK(qsize() == 0, "due item still queued"); CHECK(done == 0, "worker ended"); break;
	case 4: ms(300); CHECK(tf_sends == 1, "three due items: send rounds != 1"); CHECK(qsize() == 0, "due items still queued"); break;
	case 5: ms(100); CHECK(tf_sends == 0, "sent before the item was due"); CHECK(qsize() == 1, "item lost"); ms(1400); CHECK(tf_sends == 1, "item due in 300 ms was not sent"); CHECK(qsize() == 0, "sent item still queued"); break;
	case 6: ms(150); CHECK(tf_sends == 0, "sent with an empty queue"); LOCKQ(); addItem(-1000); pthread_cond_signal(&r->condItemAdded); UNLOCKQ(); ms(300); CHECK(tf_sends == 1, "item added while waiting was not sent"); break;
	case 7: case 10: for (int i = 0; i < 40 && !done; i++) ms(25); CHECK(done == 1, "stopWhenIdle with an empty queue: worker did not end itself");
		CHECK(r->isRunning == 0, "isRunning not cleared"); CHECK(r->stopWhenIdle == 0, "stopWhenIdle not cleared"); if (scn == 10) CHECK(tf_sends == 1, "due item was not sent before stopping"); detached = true; break;
	case 8: ms(300); CHECK(done == 0, "worker ended with a queued item"); CHECK(r->isRunning == 1, "isRunning cleared"); CHECK(r->stopWhenIdle == 1, "stopWhenIdle cleared"); CHECK(qsize() == 1, "item lost"); break;
	case 9: ms(300); CHECK(done == 0, "worker ended itself although stopping was set"); CHECK(r->isRunning == 1, "isRunning cleared"); break;
	case 11: ms(100); CHECK(tf_sends == 0, "sent too early"); ms(250); CHECK(tf_sends == 1, "first item (200 ms) not sent"); CHECK(qsize() == 1, "queue size != 1 after the first send"); ms(400); CHECK(tf_sends == 2, "second item (400 ms) not sent"); CHECK(qsize() == 0, "queue not empty"); break;
	case 12: ms(150); LOCKQ(); pthread_cond_signal(&r->condItemAdded); UNLOCKQ(); ms(200); CHECK(tf_sends == 0, "sent after a wake-up with nothing due"); CHECK(done == 0, "worker ended"); break;
	case 13: ms(500); CHECK(tf_sends == 1, "rescheduled item: send rounds != 1 (busy loop or no send)"); CHECK(qsize() == 1, "rescheduled item left the queue"); break;
	case 14: ms(500); CHECK(done == 0, "worker ended with a rescheduled item queued"); CHECK(tf_sends == 1, "send rounds != 1"); CHECK(r->stopWhenIdle == 1, "stopWhenIdle cleared"); break;
	case 15: ms(300); CHECK(tf_sends == 1, "item at the epoch was not sent"); CHECK(qsize() == 0, "item still queued"); break;
	case 16: ms(300); CHECK(tf_sends == 0, "item due in 120 s was sent"); CHECK(qsize() == 1, "item lost"); break;
	case 17: ms(150); LOCKQ(); addItem(60000); r->stopWhenIdle = 1; pthread_cond_signal(&r->condItemAdded); UNLOCKQ(); ms(300); CHECK(done == 0, "worker ended with a queued item"); CHECK(tf_sends == 0, "sent an item due in 60 s"); break;
	}
	if (!joined && !detached) {
		LOCKQ(); r->isRunning = 0; pthread_cond_signal(&r->condItemAdded); UNLOCKQ();
		timespec dl; clock_gettime(CLOCK_REALTIME, &dl); dl.tv_sec += 5;
		int e = pthread_timedjoin_np(th, NULL, &dl);
		if (e != 0) { if (ok) snprintf(why, sizeof(why), "worker did not end within 5 s of isRunning = 0 + signal (hang), error %d", e); ok = 0; pthread_cancel(th); ms(100); }
		joined = true;
	}
	if (detached) { for (int i = 0; i < 40 && !done; i++) ms(25); }
	CHECK(tf_sent_locked == 0, "the send round was started with the queue lock held");
	/* lock must be free now */
	int tl = pthread_mutex_trylock(&r->mutexQueue);
	CHECK(tl == 0, "the queue mutex is still held after the worker ended");
	if (tl == 0) pthread_mutex_unlock(&r->mutexQueue);
	for (auto s : made) gp(s, sizeof(*s), false);
	rtList_Destroy(r->items, NULL); r->items = NULL; for (auto s : made) free(s); made.clear();
	printf("    sends=%d\n", tf_sends); fflush(stdout);
	return ok;
}
}

extern "C" void run_all_tests_AsyncSubscribeRetrier_threadFunc(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("TF_ONLY");
	for (int i = 0; tf_suite[i].test_name != NULL; i++) {
		tf_case_t *test = &tf_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("AsyncSubscribeRetrier_threadFunc: %d cases, %d passed, %d failed (0 crash cases confirmed)\n", pass + fail, pass, fail);
}
