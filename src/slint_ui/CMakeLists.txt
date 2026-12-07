cmake_minimum_required(VERSION 3.21)
project(ZeroWallUI VERSION 1.3.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Slint REQUIRED)

set(ZEROWALL_UI_PORTABLE_SOURCES
    src/main.cpp
    src/minijson.h
    src/trafficchart.cpp
    src/trafficchart.h
    src/platform/iipctransport.h
    src/platform/itrayhost.h
    ../common/platform/icryptoprovider.h
)

set(ZEROWALL_UI_PLATFORM_SOURCES "")
if (WIN32)
    list(APPEND ZEROWALL_UI_PLATFORM_SOURCES
        src/apiclient.cpp
        src/apiclient.h
        src/trayhost.cpp
        src/trayhost.h
        ../common/processhardening.cpp
        ../common/processhardening.h
        ../common/platform/cryptoprovider_win.cpp
        ZeroWallUI.rc
        ZeroWallUI.exe.manifest
    )
    add_executable(ZeroWallUI WIN32
        ${ZEROWALL_UI_PORTABLE_SOURCES}
        ${ZEROWALL_UI_PLATFORM_SOURCES}
    )
else()
    add_executable(ZeroWallUI
        ${ZEROWALL_UI_PORTABLE_SOURCES}
        ${ZEROWALL_UI_PLATFORM_SOURCES}
    )
endif()

set_target_properties(ZeroWallUI PROPERTIES
    SLINT_EMBED_RESOURCES "embed-files"
)

slint_target_sources(ZeroWallUI ui/app.slint)

target_include_directories(ZeroWallUI PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/..
)

if (WIN32)
    target_compile_definitions(ZeroWallUI PRIVATE
        UNICODE
        _UNICODE
        NOMINMAX
        WIN32_LEAN_AND_MEAN
    )
endif()

if (MSVC)
    target_compile_options(ZeroWallUI PRIVATE
        /utf-8 /W3 /wd4244 /wd4267 /wd4305 /wd4060
        $<$<CONFIG:Release>:/guard:cf>
    )
    target_link_options(ZeroWallUI PRIVATE
        $<$<CONFIG:Release>:/GUARD:CF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT /PDBALTPATH:%_PDB%>
    )
endif()

target_link_libraries(ZeroWallUI PRIVATE Slint::Slint)

if (WIN32)
    target_link_libraries(ZeroWallUI PRIVATE
        user32
        shell32
        dwmapi
        advapi32
        ole32
        comdlg32
        comctl32
        bcrypt
    )

    # Copy slint_cpp.dll next to ZeroWallUI.exe after build
    add_custom_command(TARGET ZeroWallUI POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            $<TARGET_FILE:slint_cpp-shared>
            $<TARGET_FILE_DIR:ZeroWallUI>
    )
endif()
