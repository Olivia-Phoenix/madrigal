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
option(MDG_BUILD_BENCHMARKS "Build benchmark harnesses" OFF)

set(XMPP_CONNECTION_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../XmppConnection"
    CACHE PATH "Path to the XmppConnection source tree")
set(XMPP_AUTH_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xmpp-auth"
    CACHE PATH "Path to the xmpp-auth source tree")
set(XMPP_PLATFORM_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xmpp-platform"
    CACHE PATH "Path to the xmpp-platform source tree")
set(XMPP_PERSISTENCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xmpp-persistence"
    CACHE PATH "Path to the xmpp-persistence source tree")
set(XMPP_I18N_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xmpp-i18n"
    CACHE PATH "Path to the xmpp-i18n source tree")
set(XMPP_CRYPTO_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xmpp-crypto"
    CACHE PATH "Path to the xmpp-crypto source tree")
set(XMPP_SQLITE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xmpp-sqlite"
    CACHE PATH "Path to the xmpp-sqlite source tree")
set(OP_HASHTABLE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../op_hashtable"
    CACHE PATH "Path to the op_hashtable source tree")
set(XMPP_REGIONQ_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../regionq"
    CACHE PATH "Path to the regionq source tree")
set(XM_BUILD_TESTS OFF)
set(XM_BUILD_FUZZERS OFF)
set(XA_BUILD_TESTS OFF)
set(XP_BUILD_TESTS OFF)
set(XMP_BUILD_TESTS OFF)
set(RQ_BUILD_TESTS OFF)
add_subdirectory("${XMPP_CONNECTION_DIR}" "${CMAKE_BINARY_DIR}/XmppConnection")
add_subdirectory("${XMPP_AUTH_DIR}" "${CMAKE_BINARY_DIR}/xmpp-auth")
add_subdirectory("${XMPP_PERSISTENCE_DIR}" "${CMAKE_BINARY_DIR}/xmpp-persistence")
if(NOT TARGET regionq)
    add_subdirectory("${XMPP_REGIONQ_DIR}" "${CMAKE_BINARY_DIR}/regionq")
endif()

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
    src/mdg_log.c
    src/mdg_auth.c
    src/mdg_cli.c
    src/mdg_jid.c
    src/mdg_stanza.c
    src/mdg_out.c
    src/mdg_registry.c
    src/mdg_roster.c
    src/mdg_mam.c
    src/mdg_disco.c
    src/mdg_muc.c
    src/mdg_presence.c
    src/mdg_message.c
    src/mdg_router.c
    src/mdg_worker_msg.c
    src/mdg_delivery.c
    src/mdg_thread.c
    src/mdg_worker.c
    src/mdg_state_owner.c
    src/mdg_async.c
    src/mdg_async_wire.c
    src/mdg_mam_async.c
    src/mdg_presence_async.c
    src/mdg_message_async.c
    src/mdg_muc_async.c
    src/mdg_write_gate.c
    src/mdg_roster_async.c
    src/mdg_acceptor.c
    src/mdg_server.c)
target_include_directories(madrigal_core PUBLIC src)
target_link_libraries(madrigal_core PRIVATE xmppconnection xmpp_auth xmpp_platform
    xmpp_i18n op_hashtable xmpp_persistence regionq)
mdg_enable_warnings(madrigal_core)

add_executable(madrigald src/main.c)
target_link_libraries(madrigald PRIVATE madrigal_core)
mdg_enable_warnings(madrigald)

if(MDG_BUILD_TESTS)
    target_compile_definitions(madrigal_core PRIVATE MDG_TEST_HOOKS)
    enable_testing()
    add_executable(test_mdg_settings tests/mdg_unit_settings.c)
    target_link_libraries(test_mdg_settings PRIVATE madrigal_core xmpp_platform xmpp_i18n)
    mdg_enable_warnings(test_mdg_settings)
    add_test(NAME mdg_settings COMMAND test_mdg_settings)

    add_executable(test_mdg_regionq_link tests/test_mdg_regionq_link.c)
    target_link_libraries(test_mdg_regionq_link PRIVATE madrigal_core regionq)
    mdg_enable_warnings(test_mdg_regionq_link)
    add_test(NAME mdg_regionq_link COMMAND test_mdg_regionq_link)

    add_executable(test_mdg_auth tests/mdg_unit_auth.c tests/mdg_test_support.c)
    target_link_libraries(test_mdg_auth PRIVATE madrigal_core xmpp_auth xmpp_i18n xmpp_platform xmppconnection)
    mdg_enable_warnings(test_mdg_auth)
    add_test(NAME mdg_auth COMMAND test_mdg_auth)

    add_executable(test_mdg_cli_it tests/mdg_it_cli.c tests/mdg_test_support.c)
    target_link_libraries(test_mdg_cli_it PRIVATE madrigal_core xmpp_auth xmpp_i18n xmpp_platform xmppconnection)
    target_compile_definitions(test_mdg_cli_it PRIVATE MDG_BINARY="$<TARGET_FILE:madrigald>")
    mdg_enable_warnings(test_mdg_cli_it)
    add_test(NAME mdg_cli_it COMMAND test_mdg_cli_it)

    add_executable(test_mdg_jid tests/mdg_unit_jid.c)
    target_link_libraries(test_mdg_jid PRIVATE madrigal_core xmppconnection xmpp_i18n op_hashtable)
    mdg_enable_warnings(test_mdg_jid)
    add_test(NAME mdg_jid COMMAND test_mdg_jid)

    add_executable(test_mdg_stanza tests/mdg_unit_stanza.c)
    target_link_libraries(test_mdg_stanza PRIVATE madrigal_core xmppconnection xmpp_i18n op_hashtable regionq)
    mdg_enable_warnings(test_mdg_stanza)
    add_test(NAME mdg_stanza COMMAND test_mdg_stanza)

    add_executable(test_mdg_worker_msg tests/mdg_unit_worker_msg.c)
    target_link_libraries(test_mdg_worker_msg PRIVATE madrigal_core xmppconnection xmpp_i18n op_hashtable regionq)
    mdg_enable_warnings(test_mdg_worker_msg)
    add_test(NAME mdg_worker_msg COMMAND test_mdg_worker_msg)

    add_executable(test_mdg_delivery tests/mdg_unit_delivery.c)
    target_link_libraries(test_mdg_delivery PRIVATE madrigal_core xmppconnection xmpp_i18n op_hashtable regionq)
    mdg_enable_warnings(test_mdg_delivery)
    add_test(NAME mdg_delivery COMMAND test_mdg_delivery)

    add_executable(test_mdg_worker tests/mdg_unit_worker.c tests/mdg_test_support.c)
    target_link_libraries(test_mdg_worker PRIVATE madrigal_core xmppconnection
        xmpp_i18n op_hashtable regionq xmpp_platform)
    mdg_enable_warnings(test_mdg_worker)
    add_test(NAME mdg_worker COMMAND test_mdg_worker)

    add_executable(test_mdg_registry tests/mdg_unit_registry.c)
    target_link_libraries(test_mdg_registry PRIVATE madrigal_core xmppconnection xmpp_i18n op_hashtable)
    mdg_enable_warnings(test_mdg_registry)
    add_test(NAME mdg_registry COMMAND test_mdg_registry)

    add_executable(test_mdg_roster tests/mdg_unit_roster.c tests/mdg_test_support.c
        tests/mdg_test_template.c)
    target_link_libraries(test_mdg_roster PRIVATE madrigal_core xmpp_persistence
        xmpp_auth xmppconnection xmpp_i18n op_hashtable xmpp_platform)
    mdg_enable_warnings(test_mdg_roster)
    add_test(NAME mdg_roster COMMAND test_mdg_roster)

    add_executable(test_mdg_presence tests/mdg_unit_presence.c tests/mdg_test_support.c
        tests/mdg_test_template.c)
    target_link_libraries(test_mdg_presence PRIVATE madrigal_core xmpp_persistence
        xmpp_auth xmppconnection xmpp_i18n op_hashtable xmpp_platform)
    mdg_enable_warnings(test_mdg_presence)
    add_test(NAME mdg_presence COMMAND test_mdg_presence)

    add_executable(test_mdg_message tests/mdg_unit_message.c tests/mdg_test_support.c
        tests/mdg_test_template.c)
    target_link_libraries(test_mdg_message PRIVATE madrigal_core xmpp_persistence
        xmpp_auth xmppconnection xmpp_i18n op_hashtable xmpp_platform
        xmpp_sqlite)
    mdg_enable_warnings(test_mdg_message)
    add_test(NAME mdg_message COMMAND test_mdg_message)

    add_executable(test_mdg_router tests/mdg_unit_router.c)
    target_link_libraries(test_mdg_router PRIVATE madrigal_core xmppconnection xmpp_i18n op_hashtable regionq)
    mdg_enable_warnings(test_mdg_router)
    add_test(NAME mdg_router COMMAND test_mdg_router)

    add_executable(test_mdg_mam tests/mdg_unit_mam.c tests/mdg_test_support.c
        tests/mdg_test_template.c)
    target_link_libraries(test_mdg_mam PRIVATE madrigal_core xmpp_persistence
        xmpp_auth xmppconnection xmpp_i18n op_hashtable xmpp_platform)
    mdg_enable_warnings(test_mdg_mam)
    add_test(NAME mdg_mam COMMAND test_mdg_mam)

    add_executable(test_mdg_disco tests/mdg_unit_disco.c tests/mdg_test_support.c
        tests/mdg_test_template.c)
    target_link_libraries(test_mdg_disco PRIVATE madrigal_core xmpp_persistence
        xmpp_auth xmppconnection xmpp_i18n op_hashtable xmpp_platform)
    mdg_enable_warnings(test_mdg_disco)
    add_test(NAME mdg_disco COMMAND test_mdg_disco)

    add_executable(test_mdg_server_it tests/mdg_it_server.c tests/mdg_test_client.c
        tests/mdg_test_support.c tests/mdg_test_template.c)
    target_link_libraries(test_mdg_server_it PRIVATE madrigal_core xmppconnection
        xmpp_auth xmpp_persistence xmpp_platform xmpp_i18n op_hashtable)
    target_compile_definitions(test_mdg_server_it PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    mdg_enable_warnings(test_mdg_server_it)
    add_test(NAME mdg_server_it COMMAND test_mdg_server_it)

    add_executable(test_mdg_it_routing tests/mdg_it_routing.c tests/mdg_test_client.c
        tests/mdg_test_support.c tests/mdg_test_template.c)
    target_link_libraries(test_mdg_it_routing PRIVATE madrigal_core xmppconnection
        xmpp_auth xmpp_persistence xmpp_platform xmpp_i18n op_hashtable)
    target_compile_definitions(test_mdg_it_routing PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    mdg_enable_warnings(test_mdg_it_routing)
    add_test(NAME mdg_routing_it COMMAND test_mdg_it_routing)

    add_executable(test_mdg_roster_it tests/mdg_it_roster.c tests/mdg_test_client.c
        tests/mdg_test_support.c tests/mdg_test_template.c)
    target_link_libraries(test_mdg_roster_it PRIVATE madrigal_core xmpp_persistence
        xmppconnection xmpp_auth xmpp_platform xmpp_i18n op_hashtable)
    target_compile_definitions(test_mdg_roster_it PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    mdg_enable_warnings(test_mdg_roster_it)
    add_test(NAME mdg_roster_it COMMAND test_mdg_roster_it)

    add_executable(test_mdg_presence_it tests/mdg_it_presence.c tests/mdg_test_client.c
        tests/mdg_test_support.c tests/mdg_test_template.c)
    target_link_libraries(test_mdg_presence_it PRIVATE madrigal_core xmpp_persistence
        xmppconnection xmpp_auth xmpp_platform xmpp_i18n op_hashtable)
    target_compile_definitions(test_mdg_presence_it PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    mdg_enable_warnings(test_mdg_presence_it)
    add_test(NAME mdg_presence_it COMMAND test_mdg_presence_it)

    add_executable(test_mdg_message_it tests/mdg_it_message.c tests/mdg_test_client.c
        tests/mdg_test_support.c tests/mdg_test_template.c)
    target_link_libraries(test_mdg_message_it PRIVATE madrigal_core xmpp_persistence
        xmppconnection xmpp_auth xmpp_platform xmpp_i18n op_hashtable)
    target_compile_definitions(test_mdg_message_it PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    mdg_enable_warnings(test_mdg_message_it)
    add_test(NAME mdg_message_it COMMAND test_mdg_message_it)

    add_executable(test_mdg_muc tests/mdg_unit_muc.c tests/mdg_test_support.c
        tests/mdg_test_template.c)
    target_link_libraries(test_mdg_muc PRIVATE madrigal_core xmpp_persistence
        xmpp_auth xmppconnection xmpp_i18n op_hashtable xmpp_platform
        xmpp_sqlite)
    mdg_enable_warnings(test_mdg_muc)
    add_test(NAME mdg_muc COMMAND test_mdg_muc)

    add_executable(test_mdg_mam_it tests/mdg_it_mam.c tests/mdg_test_client.c
        tests/mdg_test_support.c tests/mdg_test_template.c)
    target_link_libraries(test_mdg_mam_it PRIVATE madrigal_core xmpp_persistence
        xmppconnection xmpp_auth xmpp_platform xmpp_i18n op_hashtable)
    target_compile_definitions(test_mdg_mam_it PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    mdg_enable_warnings(test_mdg_mam_it)
    add_test(NAME mdg_mam_it COMMAND test_mdg_mam_it)

    add_executable(test_mdg_muc_it tests/mdg_it_muc.c tests/mdg_test_client.c
        tests/mdg_test_support.c tests/mdg_test_template.c)
    target_link_libraries(test_mdg_muc_it PRIVATE madrigal_core xmpp_persistence
        xmppconnection xmpp_auth xmpp_platform xmpp_i18n op_hashtable)
    target_compile_definitions(test_mdg_muc_it PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    mdg_enable_warnings(test_mdg_muc_it)
    add_test(NAME mdg_muc_it COMMAND test_mdg_muc_it)

    add_executable(test_mdg_disco_it tests/mdg_it_disco.c tests/mdg_test_client.c
        tests/mdg_test_support.c tests/mdg_test_template.c)
    target_link_libraries(test_mdg_disco_it PRIVATE madrigal_core xmpp_persistence
        xmppconnection xmpp_auth xmpp_platform xmpp_i18n op_hashtable)
    target_compile_definitions(test_mdg_disco_it PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    mdg_enable_warnings(test_mdg_disco_it)
    add_test(NAME mdg_disco_it COMMAND test_mdg_disco_it)

    add_executable(test_mdg_workers_it tests/mdg_it_workers.c
        tests/mdg_test_client.c tests/mdg_test_support.c
        tests/mdg_test_template.c)
    target_link_libraries(test_mdg_workers_it PRIVATE madrigal_core
        xmpp_persistence xmppconnection xmpp_auth xmpp_platform xmpp_i18n
        op_hashtable)
    target_compile_definitions(test_mdg_workers_it PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    mdg_enable_warnings(test_mdg_workers_it)
    add_test(NAME mdg_workers_it COMMAND test_mdg_workers_it)

    # Duplicate the existing integration executables in mailbox mode through
    # the MDG_TEST_HOOKS-only MDG_TEST_WORKERS override; direct-mode tests stay
    # registered unchanged above.
    function(mdg_add_mailbox_test ctest_name target envval)
        add_test(NAME ${ctest_name} COMMAND ${target})
        set_tests_properties(${ctest_name} PROPERTIES
            ENVIRONMENT "MDG_TEST_WORKERS=${envval}")
    endfunction()
    mdg_add_mailbox_test(mdg_cli_it_mailbox test_mdg_cli_it 2)
    mdg_add_mailbox_test(mdg_server_it_mailbox test_mdg_server_it 2)
    mdg_add_mailbox_test(mdg_routing_it_mailbox test_mdg_it_routing 2)
    mdg_add_mailbox_test(mdg_routing_it_mailbox1w test_mdg_it_routing 1)
    mdg_add_mailbox_test(mdg_roster_it_mailbox test_mdg_roster_it 2)
    mdg_add_mailbox_test(mdg_presence_it_mailbox test_mdg_presence_it 2)
    mdg_add_mailbox_test(mdg_message_it_mailbox test_mdg_message_it 2)
    mdg_add_mailbox_test(mdg_mam_it_mailbox test_mdg_mam_it 2)
    mdg_add_mailbox_test(mdg_muc_it_mailbox test_mdg_muc_it 2)
    mdg_add_mailbox_test(mdg_disco_it_mailbox test_mdg_disco_it 2)

    add_executable(test_mdg_worker_sweep_it tests/mdg_it_worker_sweep.c
        tests/mdg_test_client.c tests/mdg_test_support.c
        tests/mdg_test_template.c)
    target_link_libraries(test_mdg_worker_sweep_it PRIVATE madrigal_core
        xmpp_persistence xmppconnection xmpp_auth xmpp_platform xmpp_i18n
        op_hashtable)
    target_compile_definitions(test_mdg_worker_sweep_it PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    mdg_enable_warnings(test_mdg_worker_sweep_it)
    add_test(NAME mdg_worker_sweep_it COMMAND test_mdg_worker_sweep_it)

    add_executable(test_mdg_async tests/mdg_unit_async.c tests/mdg_test_support.c
        tests/mdg_test_template.c)
    target_link_libraries(test_mdg_async PRIVATE madrigal_core xmpp_persistence
        xmpp_auth xmppconnection xmpp_i18n op_hashtable xmpp_platform)
    mdg_enable_warnings(test_mdg_async)
    add_test(NAME mdg_async COMMAND test_mdg_async)

    add_executable(test_mdg_async_it tests/mdg_it_async.c
        tests/mdg_test_client.c tests/mdg_test_support.c
        tests/mdg_test_template.c)
    target_link_libraries(test_mdg_async_it PRIVATE madrigal_core
        xmpp_persistence xmppconnection xmpp_auth xmpp_platform xmpp_i18n
        op_hashtable)
    target_compile_definitions(test_mdg_async_it PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    mdg_enable_warnings(test_mdg_async_it)
    add_test(NAME mdg_async_it COMMAND test_mdg_async_it)

    add_executable(test_mdg_write_gate tests/mdg_unit_write_gate.c
        tests/mdg_test_support.c tests/mdg_test_template.c)
    target_link_libraries(test_mdg_write_gate PRIVATE madrigal_core
        xmpp_persistence xmpp_auth xmppconnection xmpp_i18n op_hashtable
        xmpp_platform)
    mdg_enable_warnings(test_mdg_write_gate)
    add_test(NAME mdg_write_gate COMMAND test_mdg_write_gate)

    add_executable(test_mdg_async_writes_it tests/mdg_it_async_writes.c
        tests/mdg_test_client.c tests/mdg_test_support.c
        tests/mdg_test_template.c)
    target_link_libraries(test_mdg_async_writes_it PRIVATE madrigal_core
        xmpp_persistence xmpp_sqlite xmppconnection xmpp_auth xmpp_platform
        xmpp_i18n op_hashtable)
    target_compile_definitions(test_mdg_async_writes_it PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    mdg_enable_warnings(test_mdg_async_writes_it)
    # Split the async-write suite by group so each CTest target stays safely
    # below the 60 s Windows debug timeout while sharing one executable.
    add_test(NAME mdg_async_writes_it COMMAND test_mdg_async_writes_it gate)
    add_test(NAME mdg_async_writes_roster_it
        COMMAND test_mdg_async_writes_it roster)
    add_test(NAME mdg_async_writes_message_it
        COMMAND test_mdg_async_writes_it message)
    add_test(NAME mdg_async_writes_muc_it
        COMMAND test_mdg_async_writes_it muc)
    add_test(NAME mdg_async_writes_keyed_it
        COMMAND test_mdg_async_writes_it keyed)

    add_executable(test_mdg_muc_async_verify_it
        tests/mdg_it_muc_async_verify.c
        tests/mdg_test_client.c tests/mdg_test_support.c
        tests/mdg_test_template.c)
    target_link_libraries(test_mdg_muc_async_verify_it PRIVATE madrigal_core
        xmpp_persistence xmppconnection xmpp_auth xmpp_platform xmpp_i18n
        op_hashtable)
    target_compile_definitions(test_mdg_muc_async_verify_it PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    mdg_enable_warnings(test_mdg_muc_async_verify_it)
    add_test(NAME mdg_muc_async_verify_it
        COMMAND test_mdg_muc_async_verify_it)

    add_executable(test_mdg_workers_stress_it tests/mdg_it_workers_stress.c
        tests/mdg_test_client.c tests/mdg_test_support.c
        tests/mdg_test_template.c)
    target_link_libraries(test_mdg_workers_stress_it PRIVATE madrigal_core
        xmpp_persistence xmpp_sqlite xmppconnection xmpp_auth xmpp_platform
        xmpp_i18n op_hashtable)
    target_compile_definitions(test_mdg_workers_stress_it PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    mdg_enable_warnings(test_mdg_workers_stress_it)
    add_test(NAME mdg_workers_stress_it COMMAND test_mdg_workers_stress_it)
endif()

if(MDG_BUILD_BENCHMARKS)
    add_executable(bench_registry bench/bench_registry.c)
    target_link_libraries(bench_registry PRIVATE madrigal_core xmppconnection xmpp_i18n op_hashtable)
    mdg_enable_warnings(bench_registry)

    add_executable(bench_server bench/bench_server.c tests/mdg_test_client.c
        tests/mdg_test_support.c)
    target_include_directories(bench_server PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_link_libraries(bench_server PRIVATE madrigal_core xmppconnection
        xmpp_auth xmpp_persistence xmpp_platform xmpp_i18n op_hashtable)
    target_compile_definitions(bench_server PRIVATE
        MDG_BINARY="$<TARGET_FILE:madrigald>"
        MDG_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/certs")
    add_dependencies(bench_server madrigald)
    mdg_enable_warnings(bench_server)

    if(NOT MSVC)
        add_executable(bench_recipient_list bench/bench_recipient_list.c)
        get_filename_component(_mdg_ws "${XMPP_CONNECTION_DIR}/.." ABSOLUTE)
        target_include_directories(bench_recipient_list PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/src
            ${XMPP_CONNECTION_DIR}/include
            ${XMPP_AUTH_DIR}/include
            ${XMPP_PLATFORM_DIR}/include
            ${XMPP_PERSISTENCE_DIR}/include
            ${XMPP_I18N_DIR}/include
            ${OP_HASHTABLE_DIR}/include
            ${_mdg_ws}/StanzaParser/include
            ${_mdg_ws}/StanzaGenerator/include)
        target_compile_options(bench_recipient_list PRIVATE -ffunction-sections -fdata-sections)
        target_link_options(bench_recipient_list PRIVATE -Wl,--gc-sections)
        mdg_enable_warnings(bench_recipient_list)

        add_executable(bench_directed_list bench/bench_directed_list.c)
        target_include_directories(bench_directed_list PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/src
            ${XMPP_CONNECTION_DIR}/include
            ${XMPP_AUTH_DIR}/include
            ${XMPP_PLATFORM_DIR}/include
            ${XMPP_PERSISTENCE_DIR}/include
            ${XMPP_I18N_DIR}/include
            ${OP_HASHTABLE_DIR}/include
            ${_mdg_ws}/StanzaParser/include
            ${_mdg_ws}/StanzaGenerator/include)
        target_compile_options(bench_directed_list PRIVATE -ffunction-sections -fdata-sections)
        target_link_options(bench_directed_list PRIVATE -Wl,--gc-sections)
        mdg_enable_warnings(bench_directed_list)

        add_executable(bench_out bench/bench_out.c)
        target_link_libraries(bench_out PRIVATE regionq)
        target_include_directories(bench_out PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/src
            ${XMPP_CONNECTION_DIR}/include
            ${XMPP_AUTH_DIR}/include
            ${XMPP_PLATFORM_DIR}/include
            ${XMPP_PERSISTENCE_DIR}/include
            ${XMPP_I18N_DIR}/include
            ${OP_HASHTABLE_DIR}/include
            ${XMPP_REGIONQ_DIR}/include
            ${_mdg_ws}/StanzaParser/include
            ${_mdg_ws}/StanzaGenerator/include)
        mdg_enable_warnings(bench_out)
    endif()
endif()
