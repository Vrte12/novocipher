#ifndef TEST_FRAMEWORK_H
#define TEST_FRAMEWORK_H

#include <stdio.h>
#include <string.h>

static int _tests_run = 0;
static int _tests_passed = 0;
static int _tests_failed = 0;

#define TEST_ASSERT(cond, msg) do { \
    _tests_run++; \
    if (cond) { \
        _tests_passed++; \
        printf("  PASS: %s\n", msg); \
    } else { \
        _tests_failed++; \
        printf("  FAIL: %s (line %d)\n", msg, __LINE__); \
    } \
} while(0)

#define TEST_ASSERT_MEM_EQ(a, b, len, msg) \
    TEST_ASSERT(memcmp(a, b, len) == 0, msg)

#define TEST_ASSERT_MEM_NEQ(a, b, len, msg) \
    TEST_ASSERT(memcmp(a, b, len) != 0, msg)

#define TEST_SUMMARY() do { \
    printf("\n========================================\n"); \
    printf("  Results: %d/%d passed", _tests_passed, _tests_run); \
    if (_tests_failed > 0) printf(", %d FAILED", _tests_failed); \
    printf("\n========================================\n"); \
} while(0)

#define TEST_RETURN() return (_tests_failed > 0) ? 1 : 0

#endif
