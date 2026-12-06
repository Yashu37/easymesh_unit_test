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

#endif
