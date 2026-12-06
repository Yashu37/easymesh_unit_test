#include <stdio.h>
#include "common.h"

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);

	// src: set_filter_value (rbus utils/rbuscli/rbuscli.c)
	run_all_tests_set_filter_value();

	return 0;
}
