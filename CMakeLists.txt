cmake_minimum_required(VERSION 3.16)
project(madrigal VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

option(MDG_WARNINGS "Enable compiler warnings" ON)
option(MDG_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
if("${CMAKE_SOURCE_DIR}" STREQUAL "${CMAKE_CURRENT_SOURCE_DIR}")
    set(MDG_DEFAULT_BUILD_TESTS ON)
else()
    set(MDG_DEFAULT_BUILD_TESTS OFF)
endif()
option(MDG_BUILD_TESTS "Build the test suite" ${MDG_DEFAULT_BUILD_TESTS})

set(XMPP_CONNECTION_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../XmppConnection"
    CACHE PATH "Path to the XmppConnection source tree")
set(XMPP_AUTH_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xmpp-auth"
    CACHE PATH "Path to the xmpp-auth source tree")
set(XMPP_PLATFORM_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xmpp-platform"
    CACHE PATH "Path to the xmpp-platform source tree")
set(XM_BUILD_TESTS OFF)
set(XM_BUILD_FUZZERS OFF)
set(XA_BUILD_TESTS OFF)
set(XP_BUILD_TESTS OFF)
add_subdirectory("${XMPP_CONNECTION_DIR}" "${CMAKE_BINARY_DIR}/XmppConnection")
add_subdirectory("${XMPP_AUTH_DIR}" "${CMAKE_BINARY_DIR}/xmpp-auth")

# Extensions off applies to Madrigal's own targets only: the sibling
# XmppConnection build relies on GNU extensions (e.g. clock_gettime in
# xm_util.c) for its own targets, created before this point.
set(CMAKE_C_EXTENSIONS OFF)

function(mdg_enable_warnings target)
    if(MDG_WARNINGS)
        if(MSVC)
            target_compile_options(${target} PRIVATE /W4)
        else()
            target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
        endif()
    endif()
    if(MDG_WARNINGS_AS_ERRORS)
        if(MSVC)
            target_compile_options(${target} PRIVATE /WX)
        else()
            target_compile_options(${target} PRIVATE -Werror)
        endif()
    endif()
    if(MSVC)
        target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
endfunction()

add_library(madrigal_core STATIC
    src/mdg_settings.c
    src/mdg_log.c)
target_include_directories(madrigal_core PUBLIC src)
target_link_libraries(madrigal_core PRIVATE xmpp_platform xmpp_i18n)
mdg_enable_warnings(madrigal_core)

if(MDG_BUILD_TESTS)
    enable_testing()
    add_executable(test_mdg_settings tests/mdg_unit_settings.c)
    target_link_libraries(test_mdg_settings PRIVATE madrigal_core xmpp_platform xmpp_i18n)
    mdg_enable_warnings(test_mdg_settings)
    add_test(NAME mdg_settings COMMAND test_mdg_settings)
endif()
