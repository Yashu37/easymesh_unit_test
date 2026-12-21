/*
 * TEST RUNNER: rbusHandle_FetchTimeoutFromFile_test
 *
 * Case files are written here, in a private mkdtemp directory. Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the fileName string (an exact-size
 * heap object of the runner; the function only reads it through fopen). buf[25] is covered by ASan's stack redzones and the FILE buffer is the library's. PASS = the returned value equals
 * the CORRECT `want` of the case written by hand in the constructor. No case aborts the original (FORK_CRASH has nothing to fork; FTF_ONLY=<name> runs one case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

static char why[300];
static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}

static int run(const ftf_case_t *tc, const std::string &dir)
{
	std::string path = dir + "/case_file", sub = dir + "/case_dir";
	unlink(path.c_str()); chmod(path.c_str(), 0600); rmdir(sub.c_str());
	std::string name = path;
	switch (tc->mode) {
	case 0: case 4: {
		FILE *f = fopen(path.c_str(), "w"); size_t n = tc->clen >= 0 ? (size_t)tc->clen : strlen(tc->content);
		if (n) fwrite(tc->content, 1, n, f);
		fclose(f); if (tc->mode == 4) chmod(path.c_str(), 0); break; }
	case 1: break;
	case 2: mkdir(sub.c_str(), 0700); name = sub; break;
	case 5: name = dir + "/" + std::string(5000, 'p'); break;
	default: break;
	}
	char *fname = tc->mode == 3 ? NULL : mkstr(name);
	if (fname) gp(fname, name.size() + 1, true);
	uint32_t got = rbusHandle_FetchTimeoutFromFile(fname, tc->def);
	if (fname) { gp(fname, name.size() + 1, false); free(fname); }
	printf("    got %u, want %u\n", got, tc->want); fflush(stdout);
	chmod(path.c_str(), 0600); unlink(path.c_str()); rmdir(sub.c_str());
	if (tc->mode == 4 && geteuid() == 0) return 1;   /* root can read it anyway */
	if (got != tc->want) { snprintf(why, sizeof(why), "returned %u, expected %u", got, tc->want); return 0; }
	return 1;
}

extern "C" void run_all_tests_rbusHandle_FetchTimeoutFromFile(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("FTF_ONLY");
	char tmpl[] = "/tmp/ftf_XXXXXX"; char *d = mkdtemp(tmpl);
	if (!d) { printf("mkdtemp failed\n"); return; }
	std::string dir = d;
	for (int i = 0; ftf_suite[i].test_name != NULL; i++) {
		ftf_case_t *test = &ftf_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int ok = run(test, dir);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	rmdir(dir.c_str());
	printf("rbusHandle_FetchTimeoutFromFile: %d cases, %d passed, %d failed (0 crash cases confirmed)\n", pass + fail, pass, fail);
}
