#include <stdio.h>
#include <stdlib.h>

#include "pqsb.h"

static int failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                    \
        }                                                                  \
    } while (0)

static void test_selftest(void) {
    CHECK(pqsb_selftest() == PQSB_OK);
}

int main(void) {
    test_selftest();
    if (failures != 0) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("pqsb-core: all tests passed\n");
    return EXIT_SUCCESS;
}
