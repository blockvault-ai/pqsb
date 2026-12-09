#ifndef PQSB_TEST_H
#define PQSB_TEST_H

#include <stdio.h>

extern int pqsb_test_failures;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            pqsb_test_failures++;                                          \
        }                                                                  \
    } while (0)

void test_mainnet_pins88(void);
void test_upstream_tags(void);
void test_keys(void);
void test_search_level64(void);
void test_pool_rules(void);
void test_length_windows(void);
void test_api(void);
void test_funding(void);
void test_gpujob(void);

#endif
