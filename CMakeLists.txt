cmake_minimum_required(VERSION 3.16)
project(netanal
        VERSION 1.0.0 # CI_PROJECT_VERSION
    )

option(BUILD_SHARED_LIBS "Build shared libs" OFF)
option(AUIB_FORCE_PRECOMPILED "AUI.Boot: force precompiled dependencies" OFF)
option(AUIB_NO_PRECOMPILED "AUI.Boot: disable precompiled dependencies" OFF)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# MinGW: without this the executables need libwinpthread-1.dll next to them
if (MINGW)
    add_link_options(-static)
endif()

set(AUI_VERSION 7f573c8dc9d14518d3cbacfc2a449bb1073d8d54)

include(aui.boot.cmake)

auib_import(aui https://github.com/aui-framework/aui
        COMPONENTS core views curl json crypt dev_extras
        VERSION ${AUI_VERSION})


# ---- localization -----------------------------------------------------------------------------------------------
# The catalogs of lang/ are available as ":lang/<code>.lang" in every executable (AI18n loads them from there).
# en-US.lang is the keys of both catalogs as they are: the source strings are English, so the English catalog is
# generated and never edited. A change to a catalog re-runs the configure.

set(NETANAL_EN_US_LANG ${CMAKE_BINARY_DIR}/lang/en-US.lang)
function(netanal_generate_en_us_lang)
    # file(STRINGS) drops the characters outside ASCII and a line starting with "[" breaks a CMake list, so the
    # lines are cut by hand
    set(_out "")
    set(_seen "\n")
    foreach(_catalog ru-RU.lang zh-CN.lang)
        file(READ ${CMAKE_CURRENT_SOURCE_DIR}/lang/${_catalog} _rest)
        while(TRUE)
            string(FIND "${_rest}" "\n" _nl)
            if(_nl EQUAL -1)
                set(_line "${_rest}")
                set(_rest "")
            else()
                string(SUBSTRING "${_rest}" 0 ${_nl} _line)
                math(EXPR _after "${_nl} + 1")
                string(SUBSTRING "${_rest}" ${_after} -1 _rest)
            endif()
            if(NOT _line MATCHES "^#" AND NOT _line STREQUAL "")
                string(FIND "${_line}" "=" _eq)
                string(SUBSTRING "${_line}" 0 ${_eq} _key)
                string(FIND "${_seen}" "\n${_key}\n" _at)
                if(_at EQUAL -1)
                    string(APPEND _seen "${_key}\n")
                    string(APPEND _out "${_key}=${_key}\n")
                endif()
            endif()
            if(_rest STREQUAL "")
                break()
            endif()
        endwhile()
    endforeach()
    # AI18n reads up to LF and would keep the CR from a Windows text file in each value.
    file(GENERATE OUTPUT "${NETANAL_EN_US_LANG}" CONTENT "${_out}" NEWLINE_STYLE LF)
endfunction()
netanal_generate_en_us_lang()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/lang/ru-RU.lang
        ${CMAKE_CURRENT_SOURCE_DIR}/lang/zh-CN.lang)

# Compiles the catalogs into an object library that every executable links.
add_library(netanal_lang OBJECT)
aui_link(netanal_lang PRIVATE aui::core)
aui_compile_assets_add(netanal_lang ${NETANAL_EN_US_LANG} lang/en-US.lang)
file(GLOB_RECURSE _catalogs CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/lang/*.lang)
foreach(_catalog IN LISTS _catalogs)
    get_filename_component(_name ${_catalog} NAME)
    aui_compile_assets_add(netanal_lang ${_catalog} lang/${_name})
endforeach()


# Probing and reporting, shared by the GUI, the CLI and the tests.
add_subdirectory(core)


# GUI
aui_executable(${PROJECT_NAME})
aui_link(${PROJECT_NAME} PRIVATE aui::core aui::views)

if (AUI_PLATFORM_LINUX)
    # tray icon and notifications
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(DBUS REQUIRED IMPORTED_TARGET dbus-1)
    target_link_libraries(${PROJECT_NAME} PRIVATE PkgConfig::DBUS)
endif()
target_link_libraries(${PROJECT_NAME} PRIVATE netanal_core netanal_lang)
aui_compile_assets(${PROJECT_NAME})
if (CMAKE_BUILD_TYPE STREQUAL "Debug")
    # remote agent for aui-remote; never in release builds
    aui_link(${PROJECT_NAME} PRIVATE aui::dev_extras)
endif()

aui_enable_tests(${PROJECT_NAME})
if (TARGET Tests) # not created when cross-compiling
    target_link_libraries(Tests PRIVATE netanal_core netanal_lang)
    # the localization test reads the catalogs and the sources
    target_compile_definitions(Tests PRIVATE NETANAL_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
endif()

aui_app(TARGET ${PROJECT_NAME}
        NAME "NetAnal"
        VENDOR "NetAnal"
        ICON "assets/img/icon.svg"
)


# Console
add_subdirectory(cli)

# MSVC reads the sources in the active code page; they are UTF-8
foreach(_target ${PROJECT_NAME} netanal_cli netanal_lang Tests)
    if (TARGET ${_target})
        target_compile_options(${_target} PRIVATE $<$<CXX_COMPILER_FRONTEND_VARIANT:MSVC>:/utf-8>)
    endif()
endforeach()
