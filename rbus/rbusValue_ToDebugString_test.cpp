/*
 * TEST RUNNER: rbusValue_ToDebugString_test
 *
 * Values are built with the public API. The output buffer is an exact-size runner heap object (buflen bytes, or 256 for the "huge buflen" modes) followed by ROD_GUARD poisoned bytes
 * (allocated inside the same chunk, so the poison never reaches another object), pre-filled with 0x5A; after the call the guard is unpoisoned and checked untouched. The string the
 * handler allocates itself (buf NULL) is covered by ASan's redzone, and the value tail by the library allocation. fmt[27] is covered by ASan's stack redzone.
 * PASS = the output equals the CORRECT result computed here from the case (independent of the handler). SD_ONLY=<name> runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

namespace {
char why[600];
void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }

int run(const dbg_case_t *tc)
{
	rbusValue_t v = NULL; std::string T, S; bool setNull = false;
	if (tc->kind != 17) rbusValue_Init(&v);
	switch (tc->kind) {
	case 0: rbusValue_SetString(v, "hello"); T = "RBUS_STRING"; S = "hello"; break;
	case 1: rbusValue_SetInt32(v, -42); T = "RBUS_INT32"; S = "-42"; break;
	case 2: rbusValue_SetBoolean(v, true); T = "RBUS_BOOLEAN"; S = "true"; break;
	case 3: rbusValue_SetUInt64(v, 18446744073709551615ULL); T = "RBUS_UINT64"; S = "18446744073709551615"; break;
	case 4: T = "RBUS_NONE"; S = "(null)"; break;
	case 5: ((struct _rbusValue *)v)->type = (rbusValueType_t)99; T = "unknown type"; S = "FIXME TYPE 99"; break;
	case 6: rbusValue_SetString(v, ""); T = "RBUS_STRING"; S = ""; break;
	case 7: S.assign(5000, 'x'); rbusValue_SetString(v, S.c_str()); T = "RBUS_STRING"; break;
	case 8: rbusValue_SetString(v, "100%s%d%n"); T = "RBUS_STRING"; S = "100%s%d%n"; break;
	case 9: rbusValue_SetChar(v, 'A'); T = "RBUS_CHAR"; S = "A"; break;
	case 10: rbusValue_SetInt16(v, -1); T = "RBUS_INT16"; S = "-1"; break;
	case 11: S = "abcdefghijklmnopqrstuvwxyz"; rbusValue_SetString(v, S.c_str()); T = "RBUS_STRING"; break;
	case 12: rbusValue_SetString(v, NULL); T = "RBUS_STRING"; S = "(null)"; setNull = true; break;
	case 13: { uint8_t b[2] = {0x01, 0xAB}; rbusValue_SetBytes(v, b, 2); T = "RBUS_BYTES"; S = "01AB"; break; }
	case 14: rbusValue_SetBoolean(v, false); T = "RBUS_BOOLEAN"; S = "false"; break;
	case 15: rbusValue_SetUInt32(v, 4294967295U); T = "RBUS_UINT32"; S = "4294967295"; break;
	case 16: rbusValue_SetInt64(v, (int64_t)(-9223372036854775807LL - 1)); T = "RBUS_INT64"; S = "-9223372036854775808"; break;
	}
	(void)setNull;
	std::string exp = "rbusValue type:" + T + " value:" + S;
	why[0] = 0; int ok = 1;

	if (tc->kind == 17) {
		char *r;
		if (tc->buf == 0) r = harness_rbusValue_ToDebugString(NULL, NULL, 0);
		else { char *b = (char *)malloc(64 + ROD_GUARD); memset(b, 0x5A, 64 + ROD_GUARD); gp(b, 64, true); r = harness_rbusValue_ToDebugString(NULL, b, 64); gp(b, 64, false);
			for (int i = 0; i < 64; i++) if ((unsigned char)b[i] != 0x5A) ok = 0; if (!ok) snprintf(why, sizeof(why), "buffer written for a NULL value"); free(b); }
		if (r) { snprintf(why, sizeof(why), "returned non-NULL for a NULL value"); ok = 0; }
		return ok;
	}
	size_t buflen = 0, real = 0; char *b = NULL; size_t exlen = exp.size();
	switch (tc->buf) {
	case 0: break;
	case 1: buflen = real = exlen + 1; break;
	case 2: buflen = real = exlen; break;
	case 3: buflen = 0; real = 8; break;
	case 4: buflen = real = 1; break;
	case 5: buflen = real = exlen + 200; break;
	case 6: buflen = (size_t)1 << 32; real = 8192; break;
	case 7: buflen = ((size_t)1 << 32) + 5; real = 8192; break;
	case 8: buflen = (size_t)1 << 31; real = 8192; break;
	}
	if (tc->buf != 0) { b = (char *)malloc(real + ROD_GUARD); memset(b, 0x5A, real + ROD_GUARD); gp(b, real, true); }
	char *r = harness_rbusValue_ToDebugString(v, b, buflen);
	if (b) gp(b, real, false);
	if (tc->buf == 0) {
		if (!r) { snprintf(why, sizeof(why), "returned NULL for buf NULL"); ok = 0; }
		else { if (exp != r) { snprintf(why, sizeof(why), "got \"%.80s\", expected \"%.80s\"", r, exp.c_str()); ok = 0; } else if (strlen(r) != exlen) ok = 0; free(r); }
	} else {
		if (r != b) { snprintf(why, sizeof(why), "returned pointer is not buf"); ok = 0; }
		for (size_t i = real; i < real + ROD_GUARD && ok; i++) if ((unsigned char)b[i] != 0x5A) { snprintf(why, sizeof(why), "byte %zu behind the buffer overwritten", i - real); ok = 0; }
		if (ok) {
			if (buflen == 0) { for (size_t i = 0; i < real; i++) if ((unsigned char)b[i] != 0x5A) { snprintf(why, sizeof(why), "buffer written although buflen is 0"); ok = 0; break; } }
			else {
				size_t take = buflen - 1 < exlen ? buflen - 1 : exlen;
				if (buflen > exlen) take = exlen;
				std::string want = exp.substr(0, take);
				if (b[take] != '\0' && take < real) { snprintf(why, sizeof(why), "output of %zu characters not NUL terminated", take); ok = 0; }
				else if (strncmp(b, want.c_str(), take) != 0 || strlen(b) != take) { char tmp[90]; snprintf(tmp, sizeof tmp, "%.80s", b); snprintf(why, sizeof(why), "got \"%s\", expected the first %zu characters \"%.60s\"", tmp, take, want.c_str()); ok = 0; }
			}
		}
		free(b);
	}
	printf("    %s\n", tc->buf == 0 && r ? "(allocated by the handler)" : "(caller buffer)"); fflush(stdout);
	if (tc->kind == 5) ((struct _rbusValue *)v)->type = RBUS_NONE;
	rbusValue_Release(v);
	return ok;
}
}

extern "C" void run_all_tests_rbusValue_ToDebugString(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("SD_ONLY");
	for (int i = 0; dbg_suite[i].test_name != NULL; i++) {
		dbg_case_t *test = &dbg_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rbusValue_ToDebugString: %d cases, %d passed, %d failed (0 crash cases confirmed)\n", pass + fail, pass, fail);
}
