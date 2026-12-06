cmake_minimum_required(VERSION 3.21)
project(ZeroWallUI VERSION 1.2.6 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Slint REQUIRED)

add_executable(ZeroWallUI WIN32
    src/main.cpp
    src/apiclient.cpp
    src/apiclient.h
    src/minijson.h
    src/trafficchart.cpp
    src/trafficchart.h
    src/trayhost.cpp
    src/trayhost.h
    ../common/processhardening.cpp
    ../common/processhardening.h
    ZeroWallUI.rc
    ZeroWallUI.exe.manifest
)

set_target_properties(ZeroWallUI PROPERTIES
    SLINT_EMBED_RESOURCES "embed-files"
)

slint_target_sources(ZeroWallUI ui/app.slint)

target_include_directories(ZeroWallUI PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/..
)

target_compile_definitions(ZeroWallUI PRIVATE
    UNICODE
    _UNICODE
    NOMINMAX
    WIN32_LEAN_AND_MEAN
)

if (MSVC)
    target_compile_options(ZeroWallUI PRIVATE
        /utf-8 /W3 /wd4244 /wd4267 /wd4305 /wd4060
        $<$<CONFIG:Release>:/guard:cf>
    )
    target_link_options(ZeroWallUI PRIVATE
        $<$<CONFIG:Release>:/GUARD:CF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT /PDBALTPATH:%_PDB%>
    )
endif()

target_link_libraries(ZeroWallUI PRIVATE
    Slint::Slint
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
