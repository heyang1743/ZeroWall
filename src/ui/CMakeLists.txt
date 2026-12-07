file(GLOB_RECURSE ZEROWALL_CORE_CPP CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/*.cpp"
)
file(GLOB_RECURSE ZEROWALL_CORE_H CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/*.h"
)

# Exclude 3rdparty from the generic glob (sqlite is added explicitly below)
list(FILTER ZEROWALL_CORE_CPP EXCLUDE REGEX "/3rdparty/")
list(FILTER ZEROWALL_CORE_H EXCLUDE REGEX "/3rdparty/")

# Exclude Windows-specific platform files on non-Windows hosts
if (NOT WIN32)
    list(FILTER ZEROWALL_CORE_CPP EXCLUDE REGEX "/platform/windows/")
    list(FILTER ZEROWALL_CORE_H EXCLUDE REGEX "/platform/windows/")
endif()

set(SQLITE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../3rdparty/sqlite")
set(SQLITE_SOURCES
    ${SQLITE_DIR}/sqlite3.c
    3rdparty/sqlite/dbquery.cpp
    3rdparty/sqlite/dbutil.cpp
    3rdparty/sqlite/dbvar.cpp
    3rdparty/sqlite/sqlitedb.cpp
    3rdparty/sqlite/sqlitedbext.cpp
    3rdparty/sqlite/sqlitestmt.cpp
    3rdparty/sqlite/sqliteutilbase.cpp
)

set(COMMON_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../common")
set(COMMON_SOURCES
    ${COMMON_DIR}/fortcmnutl.c
    ${COMMON_DIR}/fortconf.c
    ${COMMON_DIR}/fortconf_conn.c
    ${COMMON_DIR}/fortconf_valid.c
    ${COMMON_DIR}/fortlog.c
    ${COMMON_DIR}/fort_wildmatch.c
    ${COMMON_DIR}/processhardening.cpp
    ${COMMON_DIR}/platform/icryptoprovider.h
)
if (WIN32)
    list(APPEND COMMON_SOURCES
        ${COMMON_DIR}/platform/cryptoprovider_win.cpp
    )
endif()

set(ZEROWALL_CORE_RESOURCES
    zerowall_icons.qrc
    zerowall_readme.qrc
    zerowall_scripts.qrc
    activity/activity_migrations.qrc
    appinfo/appinfo_migrations.qrc
    conf/conf_migrations.qrc
    conf/conf_rule.qrc
    conf/conf_whitelist.qrc
    conf/conf_zone.qrc
    dns/dns_migrations.qrc
    dns/dns_provider.qrc
    stat/stat_migrations.qrc
)

add_library(ZeroWallCoreLib STATIC
    ${ZEROWALL_CORE_CPP}
    ${ZEROWALL_CORE_H}
    ${SQLITE_SOURCES}
    ${COMMON_SOURCES}
    ${ZEROWALL_CORE_RESOURCES}
)

target_compile_definitions(ZeroWallCoreLib
    PUBLIC
        _HAVE_SQLITE_CONFIG_H
        $<$<BOOL:${WIN32}>:UNICODE _UNICODE>
    PRIVATE
        $<$<CONFIG:Debug>:SQLITE_DEBUG SQLITE_ENABLE_API_ARMOR>
)

target_include_directories(ZeroWallCoreLib
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/3rdparty
        ${CMAKE_CURRENT_SOURCE_DIR}/..
        ${CMAKE_CURRENT_SOURCE_DIR}/../version
        ${SQLITE_DIR}
)

target_link_libraries(ZeroWallCoreLib
    PUBLIC
        ZeroWallDnsLib
        Qt6::Core
        Qt6::Gui
        Qt6::Network
        Qt6::Widgets
)

if (WIN32)
    target_link_libraries(ZeroWallCoreLib
        PUBLIC
            fwpuclnt
            advapi32
            kernel32
            user32
            shell32
            uuid
            version
            ws2_32
            wtsapi32
            bcrypt
            ole32
            oleaut32
            wbemuuid
            iphlpapi
            tdh
            wintrust
            crypt32
            ntdll
            winmm
    )
endif()

zerowall_apply_hardening(ZeroWallCoreLib)
