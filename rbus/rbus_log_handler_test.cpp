/*
 * TEST RUNNER: rbus_log_handler_test
 *
 * test_lg() copies file and message into two runner-owned slabs and POISONS each slab's tail beyond the string's NUL
 * (__asan_poison_memory_region), redirects stdout into a temp file, calls the handler and unpoisons.  So a read of file / message past their NUL
 * is reported by ASan.  (tbuff[50] is the handler's own stack array and is guarded by ASan's stack redzones.)  run_all_tests builds the CORRECT
 * line from the case fields (model below) and compares it with what the handler printed: time text HH:MM:SS.uuuuuu, then the level name in width 5,
 * file:line, Thread-id and the message, or nothing when level < g_logLevel.  Rows with last = 1 break the original: they run LAST and UNFORKED
 * so a plain `make` shows the ASan abort (set LG_ONLY=<name> to run a single case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <ctype.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

#define SLAB_SZ 8192
#define PAD     64

static char fslab[SLAB_SZ + PAD];
static char mslab[SLAB_SZ + PAD];
static char cap[SLAB_SZ * 2 + 512];
static char want[SLAB_SZ * 2 + 512];
static char why[300];

static void put_slab(char *slab, const char *s, size_t *lenp)
{
	size_t len = strlen(s);

	memset(slab, 0x5A, SLAB_SZ + PAD);
	memcpy(slab, s, len + 1);
	__asan_poison_memory_region(&slab[len + 1], SLAB_SZ + PAD - (len + 1));
	*lenp = len;
}

/* poison, call, unpoison */
static void test_lg(const lg_case_t *t)
{
	size_t flen = 0, mlen = 0;
	const char *f = NULL;
	char *m = NULL;
	char tmpl[] = "/tmp/lg_capture_XXXXXX";
	int fd = mkstemp(tmpl);
	int saved;
	ssize_t n;

	if (t->file) { put_slab(fslab, t->file, &flen); f = fslab; }
	if (t->message) { put_slab(mslab, t->message, &mlen); m = mslab; }
	set_log_level_for_test(t->min_level);

	fflush(stdout);
	saved = dup(1);
	dup2(fd, 1);
	rbus_log_handler((rbusLogLevel)t->level, f, t->line, t->thread, m);
	fflush(stdout);
	dup2(saved, 1);
	close(saved);

	if (t->file) __asan_unpoison_memory_region(&fslab[flen + 1], SLAB_SZ + PAD - (flen + 1));
	if (t->message) __asan_unpoison_memory_region(&mslab[mlen + 1], SLAB_SZ + PAD - (mlen + 1));

	lseek(fd, 0, SEEK_SET);
	n = read(fd, cap, sizeof(cap) - 1);
	cap[n < 0 ? 0 : n] = 0;
	close(fd);
	unlink(tmpl);
}

/* model of the CORRECT output */
static void build_want(const lg_case_t *t)
{
	static const char *names[] = { "DEBUG", "INFO", "WARN", "ERROR", "FATAL" };
	const char *lv = (t->level >= 0 && t->level <= 4) ? names[t->level] : "";

	if (t->level < t->min_level) { want[0] = 0; return; }
	snprintf(want, sizeof(want), "%5s %s:%d -- Thread-%d: %s \r\n", lv, t->file ? t->file : "(null)", t->line, t->thread,
	         t->message ? t->message : "(null)");
}

static int check(const lg_case_t *t)
{
	build_want(t);
	if (want[0] == 0) {
		if (cap[0] != 0) { snprintf(why, sizeof(why), "printed \"%.40s\", expected nothing", cap); return 0; }
		return 1;
	}
	if (strlen(cap) < 16) { snprintf(why, sizeof(why), "output too short: \"%.40s\"", cap); return 0; }
	for (int i = 0; i < 15; i++) {          /* HH:MM:SS.uuuuuu */
		int ok = (i == 2 || i == 5) ? cap[i] == ':' : (i == 8) ? cap[i] == '.' : isdigit((unsigned char)cap[i]);
		if (!ok) { snprintf(why, sizeof(why), "time text \"%.15s\" is not HH:MM:SS.uuuuuu", cap); return 0; }
	}
	if (cap[15] != ' ') { snprintf(why, sizeof(why), "no space after the time text"); return 0; }
	if (strcmp(&cap[16], want) != 0) { snprintf(why, sizeof(why), "got \"%.70s\", expected \"%.70s\"", &cap[16], want); return 0; }
	return 1;
}

extern "C" void run_all_tests_rbus_log_handler(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("LG_ONLY");

	for (int last = 0; last < 2; last++)
		for (int i = 0; rbus_log_handler_suite[i].test_name != NULL; i++) {
			lg_case_t *test = &rbus_log_handler_suite[i];

			if (test->last != last) continue;
			if (only && strcmp(only, test->test_name) != 0) continue;
			printf("--- Running Test: %s ---\n", test->test_name);

			test_lg(test);

			int ok = check(test);
			if (ok) {
				printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
				pass++;
			} else {
				printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why);
				fail++;
			}
			printf("------------------------------------------------------------------------------------------------------------------------------\n");
		}
	printf("\nrbus_log_handler: %d cases, %d passed, %d failed\n", pass + fail, pass, fail);
}
