cmake_minimum_required(VERSION 3.21)
project(ZeroWall VERSION 1.3.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)

option(ZEROWALL_BUILD_BACKEND "Build Qt6 backend service & CLI (ZeroWall)" ON)
option(ZEROWALL_BUILD_SLINT_UI "Build native Slint desktop frontend (ZeroWallUI)" ON)
option(ZEROWALL_BUILD_TESTS "Build GoogleTest suites (requires GOOGLETEST_DIR)" ON)

# Helper function applying Microsoft SDL / Exploit Guard PE hardening on Release MSVC builds
function(zerowall_apply_hardening target_name)
    if (MSVC)
        target_compile_options(${target_name} PRIVATE
            $<$<COMPILE_LANGUAGE:CXX>:/utf-8 /Zc:__cplusplus>
            $<$<CONFIG:Release>:/guard:cf>
        )
        get_target_property(_t ${target_name} TYPE)
        if (_t STREQUAL "EXECUTABLE" OR _t STREQUAL "SHARED_LIBRARY")
            target_link_options(${target_name} PRIVATE
                $<$<CONFIG:Release>:/GUARD:CF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT /PDBALTPATH:%_PDB%>
            )
        endif()
    endif()
endfunction()

if (ZEROWALL_BUILD_BACKEND)
    set(CMAKE_AUTOMOC ON)
    set(CMAKE_AUTORCC ON)
    set(CMAKE_AUTOUIC ON)

    find_package(Qt6 REQUIRED COMPONENTS Core Gui Network Widgets)

    add_subdirectory(src/dns)
    add_subdirectory(src/ui)
    add_subdirectory(src/ui_bin)

    if (ZEROWALL_BUILD_TESTS)
        enable_testing()
        add_subdirectory(src/tests)
    endif()
endif()

if (ZEROWALL_BUILD_SLINT_UI)
    add_subdirectory(src/slint_ui)
endif()
