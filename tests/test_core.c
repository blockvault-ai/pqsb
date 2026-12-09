#include <stdio.h>
#include <stdlib.h>

#include "pqsb.h"
#include "test.h"

int pqsb_test_failures = 0;

static void test_selftest(void) {
    CHECK(pqsb_selftest() == PQSB_OK);
}

int main(void) {
    test_selftest();
    test_mainnet_pins88();
    test_upstream_tags();
    test_keys();
    test_pool_rules();
    test_length_windows();
    test_search_level64();
    test_funding();
    test_api();
    test_gpujob();
    if (pqsb_test_failures != 0) {
        fprintf(stderr, "%d failure(s)\n", pqsb_test_failures);
        return EXIT_FAILURE;
    }
    printf("pqsb-core: all tests passed\n");
    return EXIT_SUCCESS;
}
