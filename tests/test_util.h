// code project by isaiah heard and adam white
// person responsible: Adam White

// Tiny test helpers so we don't need a test library.
#pragma once

#include <cstdio>
#include <cstdlib>
#include <functional>
#include <string>
#include <vector>

namespace test {

inline int& failures() {
    static int n = 0;
    return n;
}

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            test::failures()++;                                                  \
        }                                                                        \
    } while (0)

// CHECK_THROWS(expr, ExceptionType)
#define CHECK_THROWS(expr, Ex)                                                   \
    do {                                                                         \
        bool threw = false;                                                      \
        try {                                                                    \
            expr;                                                                \
        } catch (const Ex&) {                                                    \
            threw = true;                                                        \
        }                                                                        \
        if (!threw) {                                                            \
            std::fprintf(stderr, "  FAIL %s:%d: expected %s from %s\n", __FILE__, \
                         __LINE__, #Ex, #expr);                                  \
            test::failures()++;                                                  \
        }                                                                        \
    } while (0)

struct Case {
    std::string name;
    std::function<void()> fn;
};

inline int runAll(const std::vector<Case>& cases) {
    for (auto& c : cases) {
        int before = failures();
        c.fn();
        std::printf("%s %s\n", failures() == before ? "PASS" : "FAIL", c.name.c_str());
    }
    std::printf("\n%d failure(s)\n", failures());
    return failures() == 0 ? 0 : 1;
}

}  // namespace test
