#ifndef RBUS_COMMON_H
#define RBUS_COMMON_H

#include <stddef.h>
#include <rbus.h>

/* ---- set_filter_value (utils/rbuscli/rbuscli.c) ----
 * want_type: 'I' int32, 'F' single, 'B' boolean, 'S' string (the value must equal arg)
 * last = 1 -> case breaks the original (crash), runs LAST and unforked */
typedef struct {
	const char *test_name;
	const char *arg;
	int         arg_null;
	int         value_null;
	char        want_type;
	long long   want_i;
	double      want_f;
	int         want_b;
	int         last;
} sfv_case_t;

extern sfv_case_t set_filter_value_suite[];
extern "C" void set_filter_value(const char *arg, rbusValue_t value);
extern "C" void run_all_tests_set_filter_value(void);

/* ---- completion (utils/rbuscli/rbuscli.c) ----
 * want = the CORRECT completed line (buf + completion) or NULL when no completion must be offered
 * last = 1 -> case breaks the original (crash), runs LAST and unforked */
typedef struct linenoiseCompletions { size_t len; char **cvec; } linenoiseCompletions;

typedef struct {
	const char *test_name;
	const char *buf;
	int         buf_null;
	const char *want;
	int         last;
} cmp_case_t;

extern cmp_case_t completion_suite[];
extern "C" void completion(const char *buf, linenoiseCompletions *lc);
extern "C" void cmp_capture(const char *line);   /* runner-owned slot that receives the completion line */
extern "C" void run_all_tests_completion(void);

/* ---- hints (utils/rbuscli/rbuscli.c) ----
 * want = the CORRECT returned hint text or NULL when there is no hint
 * last = 1 -> case breaks the original (crash), runs LAST and unforked */
typedef struct {
	const char *test_name;
	const char *buf;
	int         buf_null;
	int         color_null;
	int         bold_null;
	const char *want;
	int         last;
} hnt_case_t;

extern hnt_case_t hints_suite[];
extern "C" char *hints(const char *buf, int *color, int *bold);
extern "C" void run_all_tests_hints(void);

#endif
