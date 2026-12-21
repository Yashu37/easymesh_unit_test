/*
 * TEST RUNNER: rbusAsyncSubscribe_AddSubscription_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind every rbusEventSubscription_t, every eventName string and the dummy rbusHandle object (exact-size
 * runner heap objects with the guard inside the same chunk); the logging stand-in formats eventName with vsnprintf as the real logger does, so a read past its terminator is caught. The
 * queue item and the payload message are allocated by the handler / library (ASan redzones); tbuff[50] is covered by ASan's stack redzone.
 * PASS = the queue, the item fields, the payload reference count, the worker start count and the wake-ups equal the CORRECT behaviour listed in the construct file. The worker is stopped
 * and joined after every case; a worker that does not end within 5 s fails the case. AD_ONLY=<name> runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <vector>
#include <sanitizer/asan_interface.h>
#include "common.h"
extern "C" void rbusMessage_Init(struct _rbusMessage** message);
extern "C" void rbusMessage_Retain(struct _rbusMessage* message);
extern "C" void rbusMessage_Release(struct _rbusMessage* message);

namespace {
char why[500];
void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
ad_retrier_t *R() { return harness_ad_retrier(); }
void ms(int n) { usleep((useconds_t)n * 1000); }
size_t qsize() { size_t n = 0; if (R()->items) rtList_GetSize(R()->items, &n); return n; }
int refs(struct _rbusMessage *m) { return *(int *)m; }   /* rtRetainable is the first member of struct _rbusMessage */
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)

struct Obj { rbusEventSubscription_t *sub; char *name; void *handle; size_t namelen; };
std::vector<Obj> objs;
Obj mk(const char *name, bool nullName, bool nullHandle)
{
	Obj o; o.namelen = name ? strlen(name) : 0;
	o.sub = (rbusEventSubscription_t *)malloc(sizeof(rbusEventSubscription_t) + ROD_GUARD); memset(o.sub, 0, sizeof(rbusEventSubscription_t) + ROD_GUARD);
	o.name = nullName ? NULL : (char *)malloc(o.namelen + 1 + ROD_GUARD);
	if (o.name) { memset(o.name, 0x5A, o.namelen + 1 + ROD_GUARD); memcpy(o.name, name, o.namelen + 1); }
	o.handle = nullHandle ? NULL : malloc(64 + ROD_GUARD); if (o.handle) memset(o.handle, 0x5A, 64 + ROD_GUARD);
	o.sub->eventName = o.name; o.sub->handle = (rbusHandle_t)o.handle;
	gp(o.sub, sizeof(rbusEventSubscription_t), true); if (o.name) gp(o.name, o.namelen + 1, true); if (o.handle) gp(o.handle, 64, true);
	objs.push_back(o); return o;
}
void unpoisonAll() { for (auto &o : objs) { gp(o.sub, sizeof(rbusEventSubscription_t), false); if (o.name) gp(o.name, o.namelen + 1, false); if (o.handle) gp(o.handle, 64, false); } }
void freeAll() { for (auto &o : objs) { free(o.sub); free(o.name); free(o.handle); } objs.clear(); }

struct Th { int n; struct _rbusMessage *m; std::vector<Obj> mine; };
void *adder(void *p) { Th *t = (Th *)p; for (int i = 0; i < t->n; i++) harness_rbusAsyncSubscribe_AddSubscription(t->mine[(size_t)i].sub, t->m); return NULL; }

int run(const ad_case_t *tc)
{
	why[0] = 0; int ok = 1; int scn = tc->scn;
	ad_retrier_t *r = R();
	ad_starts = 0; ad_wakes = 0;
	struct _rbusMessage *msg = NULL; rbusMessage_Init(&msg);
	std::string longName(4000, 'n');
	timespec before, after; clock_gettime(CLOCK_MONOTONIC, &before);
	bool startedWorker = false;
	std::vector<AsyncSubscription_t *> items;
	auto snapshot = [&]() { items.clear(); if (!R()->items) return; rtListItem it; rtList_GetFront(R()->items, &it); while (it) { AsyncSubscription_t *s; rtListItem_GetData(it, (void **)&s); items.push_back(s); rtListItem_GetNext(it, &it); } };
	int base = refs(msg);
	switch (scn) {
	case 1: { harness_rbusAsyncSubscribe_AddSubscription(NULL, msg); CHECK(qsize() == 0, "NULL subscription queued an item"); CHECK(refs(msg) == base, "payload retained for a NULL subscription"); ms(100); CHECK(ad_starts == 0, "worker started for a NULL subscription"); break; }
	case 2: { Obj o = mk("Device.Evt.1", false, false); harness_rbusAsyncSubscribe_AddSubscription(o.sub, msg); clock_gettime(CLOCK_MONOTONIC, &after); ms(100); startedWorker = true;
		CHECK(qsize() == 1, "queue size != 1"); snapshot();
		if (ok && items.size() == 1) { AsyncSubscription_t *s = items[0];
			CHECK(s->subscription == o.sub, "item->subscription differs"); CHECK(s->handle == (void *)o.handle, "item->handle differs"); CHECK(s->payload == (void *)msg, "item->payload differs");
			CHECK(s->nextWaitTime == 0 && s->inFlight == 0 && s->cancelled == 0, "nextWaitTime / inFlight / cancelled not 0");
			CHECK(s->startTime.tv_sec == s->nextRetryTime.tv_sec && s->startTime.tv_nsec == s->nextRetryTime.tv_nsec, "nextRetryTime != startTime");
			long long st = (long long)s->startTime.tv_sec * 1000000000LL + s->startTime.tv_nsec, b = (long long)before.tv_sec * 1000000000LL + before.tv_nsec, a = (long long)after.tv_sec * 1000000000LL + after.tv_nsec;
			CHECK(st >= b && st <= a, "startTime is not 'now'"); }
		CHECK(refs(msg) == base + 1, "payload not retained exactly once"); CHECK(ad_starts == 1, "worker not started exactly once"); CHECK(r->isRunning == 1, "isRunning != 1"); break; }
	case 3: { Obj a = mk("Device.A", false, false), b = mk("Device.B", false, false); harness_rbusAsyncSubscribe_AddSubscription(a.sub, msg); harness_rbusAsyncSubscribe_AddSubscription(b.sub, msg); ms(100); startedWorker = true;
		snapshot(); CHECK(items.size() == 2, "queue size != 2"); if (ok) { CHECK(items[0]->subscription == a.sub && items[1]->subscription == b.sub, "queue order differs"); }
		CHECK(refs(msg) == base + 2, "payload not retained twice"); CHECK(ad_starts == 1, "worker not started exactly once"); break; }
	case 4: { Obj a = mk("Device.A", false, false); harness_rbusAsyncSubscribe_AddSubscription(a.sub, msg); harness_rbusAsyncSubscribe_AddSubscription(a.sub, msg); ms(100); startedWorker = true;
		CHECK(qsize() == 2, "the same subscription added twice is not queued twice"); CHECK(refs(msg) == base + 2, "payload not retained twice"); break; }
	case 5: { Obj a = mk("Device.A", false, false); harness_rbusAsyncSubscribe_AddSubscription(a.sub, NULL); ms(100); startedWorker = true; snapshot(); CHECK(items.size() == 1, "queue size != 1"); if (ok) CHECK(items[0]->payload == NULL, "payload not NULL"); break; }
	case 6: { Obj a = mk("x", true, false); harness_rbusAsyncSubscribe_AddSubscription(a.sub, msg); ms(100); startedWorker = true; CHECK(qsize() == 1, "queue size != 1"); break; }
	case 7: { Obj a = mk(longName.c_str(), false, false); harness_rbusAsyncSubscribe_AddSubscription(a.sub, msg); ms(100); startedWorker = true; CHECK(qsize() == 1, "queue size != 1"); break; }
	case 8: { Obj a = mk("Device.A", false, true); harness_rbusAsyncSubscribe_AddSubscription(a.sub, msg); ms(100); startedWorker = true; snapshot(); CHECK(items.size() == 1, "queue size != 1"); if (ok) CHECK(items[0]->handle == NULL, "handle not NULL"); break; }
	case 9: { /* a worker thread is already "running" */
		Obj a = mk("Device.A", false, false); harness_rbusAsyncSubscribe_AddSubscription(a.sub, msg); ms(100); startedWorker = true; CHECK(ad_starts == 1, "first add did not start the worker");
		Obj b = mk("Device.B", false, false); harness_rbusAsyncSubscribe_AddSubscription(b.sub, msg); ms(100); CHECK(ad_starts == 1, "second add started another worker"); CHECK(qsize() == 2, "queue size != 2"); break; }
	case 10: { /* nobody may start a worker while another thread is stopping it */
		pthread_mutex_lock(&r->mutexQueue); r->stopping = 1; pthread_mutex_unlock(&r->mutexQueue);
		Obj a = mk("Device.A", false, false); harness_rbusAsyncSubscribe_AddSubscription(a.sub, msg); ms(100);
		CHECK(ad_starts == 0, "worker started while stopping"); CHECK(r->isRunning == 0, "isRunning set while stopping"); CHECK(qsize() == 1, "item not queued while stopping");
		pthread_mutex_lock(&r->mutexQueue); r->stopping = 0; pthread_mutex_unlock(&r->mutexQueue); break; }
	case 11: { Obj a = mk("Device.A", false, false); harness_rbusAsyncSubscribe_AddSubscription(a.sub, msg); ms(150); startedWorker = true; int w0 = ad_wakes;
		Obj b = mk("Device.B", false, false); harness_rbusAsyncSubscribe_AddSubscription(b.sub, msg); ms(150); CHECK(ad_wakes > w0, "the worker was not woken by the second add"); break; }
	case 12: { for (int i = 0; i < 50; i++) { Obj a = mk("Device.Many", false, false); harness_rbusAsyncSubscribe_AddSubscription(a.sub, msg); } ms(100); startedWorker = true; CHECK(qsize() == 50, "queue size != 50"); CHECK(refs(msg) == base + 50, "payload reference count != +50"); CHECK(ad_starts == 1, "worker not started exactly once"); break; }
	case 13: { Th th[8]; pthread_t id[8];
		for (int k = 0; k < 8; k++) { th[k].n = 250; th[k].m = msg; for (int i = 0; i < 250; i++) th[k].mine.push_back(mk("Device.T", false, false)); }
		for (int k = 0; k < 8; k++) pthread_create(&id[k], NULL, adder, &th[k]);
		for (int k = 0; k < 8; k++) pthread_join(id[k], NULL);
		ms(150); startedWorker = true; CHECK(qsize() == 2000, "queue size != 2000 after 8 x 250 concurrent adds"); CHECK(refs(msg) == base + 2000, "payload reference count != +2000"); CHECK(ad_starts == 1, "worker not started exactly once"); break; }
	case 14: { Obj a = mk("", false, false); harness_rbusAsyncSubscribe_AddSubscription(a.sub, msg); ms(100); startedWorker = true; CHECK(qsize() == 1, "queue size != 1"); break; }
	case 15: { harness_rbusAsyncSubscribe_AddSubscription(NULL, msg); Obj a = mk("Device.A", false, false); harness_rbusAsyncSubscribe_AddSubscription(a.sub, msg); ms(100); startedWorker = true; CHECK(qsize() == 1, "queue size != 1"); CHECK(ad_starts == 1, "worker not started"); break; }
	}
	/* stop the worker, empty the queue */
	if (R()->items) {
		pthread_mutex_lock(&r->mutexQueue); r->isRunning = 0; pthread_cond_signal(&r->condItemAdded); pthread_mutex_unlock(&r->mutexQueue);
		if (startedWorker || ad_starts > 0) {
			timespec dl; clock_gettime(CLOCK_REALTIME, &dl); dl.tv_sec += 5;
			int e = pthread_timedjoin_np(r->threadId, NULL, &dl); if (e != 0) { CHECK(0, "worker did not end within 5 s"); }
		}
		pthread_mutex_lock(&r->mutexQueue);
		rtListItem it; rtList_GetFront(r->items, &it);
		while (it) { AsyncSubscription_t *s; rtListItem_GetData(it, (void **)&s); rtListItem_GetNext(it, &it); if (s) { if (s->payload) rbusMessage_Release((struct _rbusMessage *)s->payload); free(s); } }
		rtList_Destroy(r->items, NULL); rtList_Create(&r->items);
		pthread_mutex_unlock(&r->mutexQueue);
	}
	unpoisonAll();
	rbusMessage_Release(msg);
	freeAll();
	printf("    starts=%d wakes=%d\n", ad_starts, ad_wakes); fflush(stdout);
	return ok;
}
}

extern "C" void run_all_tests_rbusAsyncSubscribe_AddSubscription(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("AD_ONLY");
	for (int i = 0; ad_suite[i].test_name != NULL; i++) {
		ad_case_t *test = &ad_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rbusAsyncSubscribe_AddSubscription: %d cases, %d passed, %d failed (0 crash cases confirmed)\n", pass + fail, pass, fail);
}
