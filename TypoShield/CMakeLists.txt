cmake_minimum_required(VERSION 3.14)
project(TypoShield LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(typoshield INTERFACE)
target_include_directories(typoshield INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)

if(MSVC)
    add_compile_options(/W4)
else()
    add_compile_options(-O2 -Wall -Wextra -Wpedantic)
endif()

add_executable(typoshield_cli src/main.cpp)
set_target_properties(typoshield_cli PROPERTIES OUTPUT_NAME typoshield)
target_link_libraries(typoshield_cli PRIVATE typoshield)

add_executable(simulation bench/simulation.cpp)
target_link_libraries(simulation PRIVATE typoshield)

enable_testing()
foreach(TEST_NAME levenshtein bktree trie bloom engine)
    add_executable(test_${TEST_NAME} tests/test_${TEST_NAME}.cpp)
    target_include_directories(test_${TEST_NAME} PRIVATE tests)
    target_link_libraries(test_${TEST_NAME} PRIVATE typoshield)
    add_test(NAME ${TEST_NAME} COMMAND test_${TEST_NAME})
endforeach()
