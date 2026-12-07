set(BREAKPAD_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../3rdparty/breakpad/src")

set(ZEROWALL_BIN_SOURCES
    main.cpp
    3rdparty/breakpad/crashhandler.cpp
    3rdparty/breakpad/crashhandler.h
)

if (WIN32)
    list(APPEND ZEROWALL_BIN_SOURCES
        ${BREAKPAD_DIR}/client/windows/crash_generation/crash_generation_client.cc
        ${BREAKPAD_DIR}/client/windows/handler/exception_handler.cc
        ${BREAKPAD_DIR}/common/windows/guid_string.cc
        ${BREAKPAD_DIR}/common/windows/string_utils.cc
        ZeroWall.rc
        ZeroWall.exe.manifest
    )
    add_executable(ZeroWall WIN32 ${ZEROWALL_BIN_SOURCES})
else()
    add_executable(ZeroWall ${ZEROWALL_BIN_SOURCES})
endif()

target_include_directories(ZeroWall PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/3rdparty
    ${BREAKPAD_DIR}
)

target_link_libraries(ZeroWall PRIVATE ZeroWallCoreLib)

if (MSVC)
    target_compile_options(ZeroWall PRIVATE $<$<CONFIG:Release>:/Zi>)
    target_link_options(ZeroWall PRIVATE $<$<CONFIG:Release>:/DEBUG /OPT:REF /OPT:ICF>)
endif()

zerowall_apply_hardening(ZeroWall)
