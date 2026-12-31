set(EXE oci_load_ut)
set(SRC ${CMAKE_CURRENT_SOURCE_DIR}/../../../../src)
set(OCI ${SRC}/daemon/modules/image/oci)

add_executable(${EXE}
    OciLoad.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../../../mocks/storage_mock.cc
    ${CMAKE_CURRENT_SOURCE_DIR}/../../../mocks/isulad_config_mock.cc
    ${OCI}/oci_load.c
    ${OCI}/utils_images.c
    ${SRC}/daemon/common/err_msg.c
    ${SRC}/utils/sha256/sha256.c
    ${SRC}/utils/cutils/utils.c
    ${SRC}/utils/cutils/utils_array.c
    ${SRC}/utils/cutils/utils_convert.c
    ${SRC}/utils/cutils/utils_file.c
    ${SRC}/utils/cutils/utils_regex.c
    ${SRC}/utils/cutils/utils_string.c
    ${SRC}/utils/cutils/utils_timestamp.c
    ${SRC}/utils/cutils/utils_verify.c
    ${SRC}/utils/cutils/path.c
    ${SRC}/utils/cutils/map/map.c
    ${SRC}/utils/cutils/map/rb_tree.c
)

# Use the test directory and synthetic unpacked files only in this target.
# Enable GNU extensions before the forced include reads system headers.
set_property(SOURCE ${OCI}/oci_load.c APPEND PROPERTY COMPILE_DEFINITIONS
    _GNU_SOURCE
    get_oci_image_data=LoadImageData
    conf_get_isulad_rootdir=LoadRoot
    oci_get_isulad_tmpdir=LoadTmpDir
    makesure_isulad_tmpdir_perm_right=CheckLoadDir
    archive_unpack=UnpackLayers
    sha256_full_digest_str=LoadConfigDigest
    util_smart_calloc_s=LoadSmartCalloc
    util_write_nointr_in_total=LoadSnapshotWrite
)

# Redirect the FICLONE call only after the system ioctl declaration.
set_property(SOURCE ${OCI}/oci_load.c APPEND PROPERTY COMPILE_OPTIONS
    -include "${CMAKE_CURRENT_SOURCE_DIR}/load_ioctl_mock.h"
)

target_include_directories(${EXE} PRIVATE
    ${CMAKE_BINARY_DIR}/conf
    ${GTEST_INCLUDE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../../../mocks
    ${SRC}/common
    ${SRC}/daemon
    ${SRC}/daemon/common
    ${SRC}/daemon/common/cgroup
    ${SRC}/daemon/config
    ${SRC}/daemon/modules/api
    ${SRC}/daemon/modules/image
    ${OCI}
    ${OCI}/registry
    ${OCI}/storage
    ${OCI}/storage/image_store
    ${OCI}/storage/remote_layer_support
    ${SRC}/utils/cutils
    ${SRC}/utils/cutils/map
    ${SRC}/utils/sha256
    ${SRC}/utils/http
    ${SRC}/utils/tar
    ${SRC}/utils/buffer
)
target_compile_options(${EXE} PRIVATE -ffunction-sections -fdata-sections -fvisibility=hidden)
target_link_libraries(${EXE} -Wl,--gc-sections ${GTEST_BOTH_LIBRARIES} ${GMOCK_LIBRARY} ${GMOCK_MAIN_LIBRARY}
    ${CMAKE_THREAD_LIBS_INIT} ${ISULA_LIBUTILS_LIBRARY} -lcrypto -lyajl -lz)
add_test(NAME ${EXE} COMMAND ${EXE} --gtest_output=xml:${EXE}-Results.xml)
set_tests_properties(${EXE} PROPERTIES TIMEOUT 120)
