set(EXE network_files_ut)
set(SRC ${CMAKE_CURRENT_SOURCE_DIR}/../../../src)
add_executable(${EXE}
    NetworkFiles.cpp
    network_files_mock.c
    ${SRC}/daemon/executor/container_cb/execution_network.c
    ${SRC}/daemon/common/err_msg.c
    ${SRC}/utils/buffer/buffer.c
    ${SRC}/utils/cutils/utils.c
    ${SRC}/utils/cutils/utils_convert.c
    ${SRC}/utils/cutils/utils_file.c
    ${SRC}/utils/cutils/utils_string.c
    ${SRC}/utils/cutils/utils_array.c
    ${SRC}/utils/cutils/path.c
)
# Expose GNU interfaces before the mock header includes fcntl.h.
set_property(SOURCE network_files_mock.c ${SRC}/daemon/executor/container_cb/execution_network.c
    APPEND PROPERTY COMPILE_DEFINITIONS _GNU_SOURCE)
# Substitute only the calls in the test copy of execution_network.c.
# The mock and utility sources still use the real libc functions.
set_property(SOURCE ${SRC}/daemon/executor/container_cb/execution_network.c APPEND PROPERTY COMPILE_DEFINITIONS
    NETWORK_FILES_TEST_OPENAT fdopen=network_test_fdopen fchown=RecordChown
    buffer_append=network_test_buffer_append append_json_map_string_bool=network_test_map_append
    close=network_test_close fclose=network_test_fclose)
set_property(SOURCE ${SRC}/daemon/executor/container_cb/execution_network.c APPEND PROPERTY COMPILE_FLAGS
    "-include \"${CMAKE_CURRENT_SOURCE_DIR}/network_files_mock.h\"")
target_include_directories(${EXE} PRIVATE
    ${CMAKE_BINARY_DIR}/conf
    ${ISULA_LIBUTILS_INCLUDE_DIR}
    ${LIBYAJL_INCLUDE_DIR}
    ${SRC}/common
    ${SRC}/daemon/common
    ${SRC}/daemon/config
    ${SRC}/daemon/executor
    ${SRC}/daemon/executor/container_cb
    ${SRC}/daemon/modules/api
    ${SRC}/daemon/modules/container
    ${SRC}/utils/buffer
    ${SRC}/utils/cutils
    ${SRC}/utils/cutils/map
)
# The project exports executable symbols with -rdynamic. Hide this target's
# symbols so the linker can discard unused daemon callbacks and their dependencies.
target_compile_options(${EXE} PRIVATE
    -ffunction-sections
    -fdata-sections
    -fvisibility=hidden
)
target_link_libraries(${EXE}
    -Wl,--gc-sections
    ${GTEST_BOTH_LIBRARIES} ${CMAKE_THREAD_LIBS_INIT} ${ISULA_LIBUTILS_LIBRARY} ${LIBYAJL_LIBRARY})
add_test(NAME ${EXE} COMMAND ${EXE} --gtest_output=xml:${EXE}-Results.xml)
set_tests_properties(${EXE} PROPERTIES TIMEOUT 60)
