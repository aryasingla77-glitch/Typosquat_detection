#ifndef TYPOSHIELD_TEST_RUNNER_HPP
#define TYPOSHIELD_TEST_RUNNER_HPP

#include <cstdlib>
#include <functional>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace typoshield {
namespace test {

struct TestCase {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<TestCase>& tests() {
    static std::vector<TestCase> t;
    return t;
}

inline void register_test(const std::string& name, std::function<void()> fn) {
    tests().push_back({name, std::move(fn)});
}

template <typename T>
inline std::string to_debug_string(const T& val) {
    std::ostringstream oss;
    oss << val;
    return oss.str();
}

inline std::string to_debug_string(const std::string& val) {
    return "\"" + val + "\"";
}

inline std::string to_debug_string(const char* val) {
    return "\"" + std::string(val) + "\"";
}

inline int run_all_tests() {
    int passed = 0;
    int failed = 0;
    for (const auto& t : tests()) {
        try {
            t.fn();
            std::cout << "  PASS  " << t.name << "\n";
            ++passed;
        } catch (const std::exception& e) {
            std::cout << "  FAIL  " << t.name << " -- " << e.what() << "\n";
            ++failed;
        } catch (...) {
            std::cout << "  FAIL  " << t.name << " -- unknown exception\n";
            ++failed;
        }
    }
    std::cout << "\n" << passed << "/" << (passed + failed) << " tests passed.\n";
    return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

} // namespace test
} // namespace typoshield

#define ASSERT_EQ(a, b) \
    do { \
        auto _a = (a); auto _b = (b); \
        if (!(_a == _b)) { \
            std::ostringstream _oss; \
            _oss << __FILE__ << ":" << __LINE__ \
                 << " ASSERT_EQ(" #a ", " #b ") failed: " \
                 << typoshield::test::to_debug_string(_a) \
                 << " != " << typoshield::test::to_debug_string(_b); \
            throw std::runtime_error(_oss.str()); \
        } \
    } while (0)

#define ASSERT_TRUE(cond) \
    do { \
        if (!(cond)) { \
            std::ostringstream _oss; \
            _oss << __FILE__ << ":" << __LINE__ \
                 << " ASSERT_TRUE(" #cond ") failed"; \
            throw std::runtime_error(_oss.str()); \
        } \
    } while (0)

#define ASSERT_FALSE(cond) \
    do { \
        if ((cond)) { \
            std::ostringstream _oss; \
            _oss << __FILE__ << ":" << __LINE__ \
                 << " ASSERT_FALSE(" #cond ") failed"; \
            throw std::runtime_error(_oss.str()); \
        } \
    } while (0)

#define TEST(suite, name) \
    static void _fn_##suite##_##name(); \
    namespace { \
    struct _Reg_##suite##_##name { \
        _Reg_##suite##_##name() { \
            typoshield::test::register_test(#suite "." #name, _fn_##suite##_##name); \
        } \
    } _reg_instance_##suite##_##name; \
    } \
    static void _fn_##suite##_##name()

#endif // TYPOSHIELD_TEST_RUNNER_HPP
