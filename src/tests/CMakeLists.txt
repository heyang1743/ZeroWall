set(GOOGLETEST_DIR "$ENV{GOOGLETEST_DIR}" CACHE PATH "Path to GoogleTest source tree")

if (NOT EXISTS "${GOOGLETEST_DIR}/googletest/src/gtest-all.cc")
    message(STATUS "GOOGLETEST_DIR not set or invalid ('${GOOGLETEST_DIR}'); skipping ZeroWall test suites.")
    return()
endif()

find_package(Qt6 REQUIRED COMPONENTS Test)

set(GTEST_PATH "${GOOGLETEST_DIR}/googletest")
set(GMOCK_PATH "${GOOGLETEST_DIR}/googlemock")

add_library(ZeroWallTestCommon STATIC
    Common/mocks/mockappinfocache.cpp
    Common/mocks/mockappinfocache.h
    Common/mocks/mockquotamanager.cpp
    Common/mocks/mockquotamanager.h
    Common/mocks/mocksqlitestmt.cpp
    Common/mocks/mocksqlitestmt.h
    Common/googletest.h
    ${GTEST_PATH}/src/gtest-all.cc
    ${GMOCK_PATH}/src/gmock-all.cc
)

target_compile_definitions(ZeroWallTestCommon PUBLIC GTEST_LANG_CXX11)
target_include_directories(ZeroWallTestCommon PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/Common
    ${GTEST_PATH}
    ${GTEST_PATH}/include
    ${GMOCK_PATH}
    ${GMOCK_PATH}/include
)
target_link_libraries(ZeroWallTestCommon PUBLIC ZeroWallCoreLib Qt6::Test)
zerowall_apply_hardening(ZeroWallTestCommon)

function(zerowall_add_test_suite suite_name)
    file(GLOB _suite_headers "${CMAKE_CURRENT_SOURCE_DIR}/${suite_name}/*.h")
    add_executable(${suite_name}
        ${suite_name}/tst_main.cpp
        ${_suite_headers}
    )
    target_link_libraries(${suite_name} PRIVATE ZeroWallTestCommon)
    zerowall_apply_hardening(${suite_name})
    add_test(NAME ${suite_name} COMMAND ${suite_name})
endfunction()

zerowall_add_test_suite(ActivityTest)
zerowall_add_test_suite(ConfTest)
zerowall_add_test_suite(DnsTest)
zerowall_add_test_suite(LogBufferTest)
zerowall_add_test_suite(PalTest)
zerowall_add_test_suite(SecurityTest)
zerowall_add_test_suite(StatTest)
zerowall_add_test_suite(UtilTest)
