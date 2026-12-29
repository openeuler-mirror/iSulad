// SPDX-License-Identifier: MulanPSL-2.0
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <gtest/gtest.h>
#include "err_msg.h"
#include "load_ioctl_mock.h"
#include "mediatype.h"
#include "oci_image.h"
#include "oci_load.h"
#include "sha256.h"
#include "storage_mock.h"
#include "util_archive.h"
#include "utils.h"

using testing::_;
using testing::Return;

constexpr size_t K_DEFAULT_LAYER_COUNT = 2;

// The load operation owns this temporary directory until storage returns.
static std::string g_layerDir;
static size_t g_layerCount = K_DEFAULT_LAYER_COUNT;

enum class LoadFault { NONE, LAYER_ARRAY, SNAPSHOT_WRITE, CONFIG_DIGEST, CONFIG_MISMATCH };
static LoadFault g_fault = LoadFault::NONE;

extern "C" char *LoadConfigDigest(char *config)
{
    if (g_fault == LoadFault::CONFIG_DIGEST) {
        g_fault = LoadFault::NONE;
        return nullptr;
    }
    if (g_fault == LoadFault::CONFIG_MISMATCH) {
        g_fault = LoadFault::NONE;
        char other[] = "{}";
        return sha256_full_digest_str(other);
    }
    return sha256_full_digest_str(config);
}

extern "C" void *LoadSmartCalloc(size_t unit, size_t count)
{
    if (g_fault == LoadFault::LAYER_ARRAY && unit == sizeof(load_layer_blob_t *) && count == g_layerCount) {
        g_fault = LoadFault::NONE;
        errno = ENOMEM;
        return nullptr;
    }
    return util_smart_calloc_s(unit, count);
}

extern "C" int LoadCloneIoctl(int dst, unsigned long request, int src)
{
    if (g_fault == LoadFault::SNAPSHOT_WRITE) {
        // Ensure the copy fallback runs even on filesystems with reflinks.
        errno = EOPNOTSUPP;
        return -1;
    }
    return ioctl(dst, request, src);
}

extern "C" ssize_t LoadSnapshotWrite(int fd, const char *buf, size_t count)
{
    if (g_fault == LoadFault::SNAPSHOT_WRITE) {
        g_fault = LoadFault::NONE;
        errno = ENOSPC;
        return -1;
    }
    return util_write_nointr_in_total(fd, buf, count);
}

extern "C" oci_image_module_data *LoadImageData()
{
    static char root[] = "/tmp";
    static oci_image_module_data data {};
    data.root_dir = root;
    return &data;
}

extern "C" char *LoadRoot()
{
    return util_strdup_s(LoadImageData()->root_dir);
}

extern "C" int CheckLoadDir(const char *)
{
    return 0;
}

extern "C" char *LoadTmpDir(const char *root)
{
    return util_strdup_s(root);
}

extern "C" int UnpackLayers(const io_read_wrapper *, const char *dir, const archive_options *, const char *, char **)
{
    // One gzip layer followed by one or more references to a plain tar.
    constexpr size_t block = 512;
    const std::string raw(2 * block, '\0');
    g_layerDir = dir;
    const auto first = g_layerDir + "/first.gz";
    const auto next = g_layerDir + "/next.tar";
    gzFile file = gzopen(first.c_str(), "wb");
    if (file == nullptr) {
        return -1;
    }
    int written = gzwrite(file, raw.data(), raw.size());
    if (gzclose(file) != Z_OK || written != static_cast<int>(raw.size())) {
        return -1;
    }
    // Exercise more than one copy buffer and a final partial buffer.
    constexpr size_t plainSize = (BUFSIZ / block + 1) * block;
    std::ofstream(next, std::ios::binary) << std::string(plainSize, '\0');
    std::unique_ptr<char, decltype(&free)> gzipId(sha256_full_gzip_digest(first.c_str()), free);
    std::unique_ptr<char, decltype(&free)> plainId(sha256_full_file_digest(next.c_str()), free);
    if (!gzipId || !plainId) {
        return -1;
    }
    std::ofstream manifest(g_layerDir + "/manifest.json");
    std::ofstream config(g_layerDir + "/config.json");
    manifest << R"([{"Config":"config.json","RepoTags":["demo:latest"],"Layers":["first.gz")";
    config << R"({"architecture":"amd64","os":"linux","created":"2024-01-01T00:00:00Z",)"
           << R"("rootfs":{"type":"layers","diff_ids":[")" << gzipId.get() << '"';
    for (size_t i = 1; i < g_layerCount; i++) {
        manifest << R"(,"next.tar")";
        config << R"(,")" << plainId.get() << '"';
    }
    manifest << "]}]";
    config << "]}}";
    manifest.close();
    config.close();
    return manifest && config ? 0 : -1;
}

class OciLoad : public testing::Test {
protected:
    testing::NiceMock<MockStorage> storage;
    std::string manifestJson;

    struct Blob {
        std::string digest;
        int64_t size = 0;
    };

    void ReuseImage(std::string &top)
    {
        ON_CALL(storage, StorageImgCreate(_, _, _, _))
            .WillByDefault([&top](const char *, const char *parent, const char *, storage_img_create_options *opts) {
                const auto expected = util_to_timestamp_from_str("2024-01-01T00:00:00Z");
                EXPECT_EQ(0, util_types_timestamp_cmp(&expected, opts->create_time));
                top = parent;
                return -1;
            });
        ON_CALL(storage, StorageGetImgTopLayer(_))
            .WillByDefault([&top](const char *) { return util_strdup_s(top.c_str()); });
    }

    void CaptureManifest()
    {
        constexpr size_t kBigDataValueIndex = 2;
        EXPECT_CALL(storage, StorageImgSetBigData(_, testing::StrNe("manifest"), _)).WillOnce(Return(0));
        EXPECT_CALL(storage, StorageImgSetBigData(_, testing::StrEq("manifest"), _))
            .WillOnce(testing::DoAll(testing::SaveArg<kBigDataValueIndex>(&manifestJson), Return(0)));
    }

    void CheckManifest(const Blob &first, const Blob &second)
    {
        parser_error err = nullptr;
        std::unique_ptr<oci_image_manifest, decltype(&free_oci_image_manifest)> manifest(
            oci_image_manifest_parse_data(manifestJson.c_str(), nullptr, &err), free_oci_image_manifest);
        free(err);
        ASSERT_NE(nullptr, manifest.get());
        ASSERT_EQ(K_DEFAULT_LAYER_COUNT, manifest->layers_len);
        ASSERT_NE(nullptr, manifest->layers[0]);
        ASSERT_NE(nullptr, manifest->layers[1]);
        EXPECT_STREQ(MediaTypeDockerSchema2LayerGzip, manifest->layers[0]->media_type);
        EXPECT_STREQ(first.digest.c_str(), manifest->layers[0]->digest);
        EXPECT_EQ(first.size, manifest->layers[0]->size);
        EXPECT_STREQ(MediaTypeDockerSchema2Layer, manifest->layers[1]->media_type);
        EXPECT_STREQ(second.digest.c_str(), manifest->layers[1]->digest);
        EXPECT_EQ(second.size, manifest->layers[1]->size);
    }

    void SetUp() override
    {
        MockStorage_SetMock(&storage);
        ON_CALL(storage, StorageIncHoldRefs(_)).WillByDefault(Return(-1));
    }

    void TearDown() override
    {
        EXPECT_EQ(LoadFault::NONE, g_fault);
        g_fault = LoadFault::NONE;
        MockStorage_SetMock(nullptr);
        DAEMON_CLEAR_ERRMSG();
    }

    int Load(size_t layerCount = K_DEFAULT_LAYER_COUNT)
    {
        char input[] = "/dev/null";
        im_load_request request {};
        request.file = input;
        g_layerDir.clear();
        g_layerCount = layerCount;
        const int ret = oci_do_load(&request);
        EXPECT_FALSE(g_layerDir.empty());
        const auto workdir = g_layerDir.substr(0, g_layerDir.rfind('/'));
        EXPECT_FALSE(util_dir_exists(workdir.c_str()));
        return ret;
    }

    static void ChangeInput(const std::string &path)
    {
        std::fstream file(path, std::ios::in | std::ios::out | std::ios::binary);
        file.put('X');
        file.close();
        ASSERT_TRUE(file.good());
    }

    void ExpectRollbackFrom(const std::string &created)
    {
        auto checkLayer = [&created](const char *id) {
            EXPECT_EQ(created, id);
            return 0;
        };
        EXPECT_CALL(storage, StorageDecHoldRefs(_)).WillOnce(checkLayer);
        EXPECT_CALL(storage, StorageLayerChainDelete(_)).WillOnce(checkLayer);
    }

    void ExpectSecondLayerFailure(void (*change)(const std::string &), const char *reason)
    {
        std::string created;
        EXPECT_CALL(storage, StorageImgCreate(_, _, _, _)).Times(0);
        testing::InSequence sequence;
        EXPECT_CALL(storage, StorageLayerCreate(_, _))
            .WillOnce([&created, change](const char *id, storage_layer_create_opts_t *) {
                created = id;
                change(g_layerDir + "/next.tar");
                return 0;
            });
        ExpectRollbackFrom(created);

        EXPECT_NE(0, Load());
        ASSERT_NE(nullptr, g_isulad_errmsg);
        EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find(reason));
    }
};

TEST_F(OciLoad, ConfigCheckFailurePrecedesRegistration)
{
    struct layer parent {};
    EXPECT_CALL(storage, StorageIncHoldRefs(_)).WillOnce(Return(0)).WillOnce(Return(-1));
    EXPECT_CALL(storage, StorageLayerGet(_)).WillOnce(Return(&parent));
    EXPECT_CALL(storage, StorageDecHoldRefs(_)).WillOnce(Return(0));
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).Times(0);
    EXPECT_CALL(storage, StorageLayerChainDelete(_)).Times(0);
    EXPECT_CALL(storage, StorageImgCreate(_, _, _, _)).Times(0);
    EXPECT_CALL(storage, StorageImgAddName(_, _)).Times(0);
    EXPECT_CALL(storage, StorageImgSetBigData(_, _, _)).Times(0);
    EXPECT_CALL(storage, StorageImgDelete(_, _)).Times(0);
    g_fault = LoadFault::CONFIG_DIGEST;
    EXPECT_NE(0, Load());
}

TEST_F(OciLoad, ConfigMismatchStopsBeforeNewLayers)
{
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).Times(0);
    EXPECT_CALL(storage, StorageImgCreate(_, _, _, _)).Times(0);
    EXPECT_CALL(storage, StorageImgAddName(_, _)).Times(0);
    EXPECT_CALL(storage, StorageImgSetBigData(_, _, _)).Times(0);
    EXPECT_CALL(storage, StorageImgDelete(_, _)).Times(0);
    g_fault = LoadFault::CONFIG_MISMATCH;
    EXPECT_NE(0, Load());
    ASSERT_NE(nullptr, g_isulad_errmsg);
    EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find("Config digest mismatch"));
}

TEST_F(OciLoad, ReimportKeepsExistingImageOnConfigWriteFailure)
{
    std::string top;
    ReuseImage(top);
    EXPECT_CALL(storage, StorageImgSetBigData(_, testing::StrNe("manifest"), _)).WillOnce(Return(-1));
    EXPECT_CALL(storage, StorageImgDelete(_, _)).Times(0);
    EXPECT_NE(0, Load());
    EXPECT_FALSE(top.empty());
}

TEST_F(OciLoad, NewImageRolledBackOnConfigWriteFailure)
{
    EXPECT_CALL(storage, StorageImgCreate(_, _, _, _)).WillOnce(Return(0));
    EXPECT_CALL(storage, StorageImgSetBigData(_, testing::StrNe("manifest"), _)).WillOnce(Return(-1));
    EXPECT_CALL(storage, StorageImgDelete(_, true)).WillOnce(Return(0));
    EXPECT_NE(0, Load());
}

TEST_F(OciLoad, NewImageRolledBackOnTagFailure)
{
    EXPECT_CALL(storage, StorageImgCreate(_, _, _, _)).WillOnce(Return(0));
    EXPECT_CALL(storage, StorageImgAddName(_, _)).WillOnce(Return(-1));
    EXPECT_CALL(storage, StorageImgSetBigData(_, _, _)).Times(0);
    EXPECT_CALL(storage, StorageImgDelete(_, true)).WillOnce(Return(0));
    EXPECT_NE(0, Load());
}

TEST_F(OciLoad, ReimportStoresConfigMatchingImageId)
{
    std::string top;
    ReuseImage(top);
    EXPECT_CALL(storage, StorageImgSetBigData(_, testing::StrNe("manifest"), _))
        .WillOnce([](const char *id, const char *key, const char *value) {
            std::string config(value);
            std::unique_ptr<char, decltype(&free)> digest(sha256_full_digest_str(&config[0]), free);
            EXPECT_STREQ(digest.get(), key);
            EXPECT_EQ(std::string("sha256:") + id, key);
            return 0;
        });
    EXPECT_CALL(storage, StorageImgSetBigData(_, testing::StrEq("manifest"), _)).WillOnce(Return(0));
    EXPECT_CALL(storage, StorageImgDelete(_, _)).Times(0);
    EXPECT_EQ(0, Load());
    EXPECT_FALSE(top.empty());
}

TEST_F(OciLoad, StorageReadsVerifiedSnapshot)
{
    Blob first;
    Blob second;
    CaptureManifest();
    EXPECT_CALL(storage, StorageLayerChainDelete(_)).Times(0);
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).Times(K_DEFAULT_LAYER_COUNT).WillRepeatedly(
        [&](const char *, storage_layer_create_opts_t *opts) {
            struct stat st {};
            EXPECT_EQ(0, stat(opts->layer_data_path, &st));
            Blob &blob = opts->parent == nullptr ? first : second;
            blob.digest = opts->compressed_digest;
            blob.size = st.st_size;
            EXPECT_EQ(0u, st.st_nlink);
            EXPECT_EQ(0u, st.st_mode & (S_IWUSR | S_IWGRP | S_IWOTH));
            std::ifstream reader(opts->layer_data_path, std::ios::binary);
            const std::string original((std::istreambuf_iterator<char>(reader)), std::istreambuf_iterator<char>());
            EXPECT_FALSE(original.empty());
            ChangeInput(g_layerDir + (opts->parent == nullptr ? "/first.gz" : "/next.tar"));
            // tar-split rewinds the same reader after unpacking the layer.
            reader.seekg(0);
            EXPECT_TRUE(reader.good());
            const std::string reread((std::istreambuf_iterator<char>(reader)), std::istreambuf_iterator<char>());
            EXPECT_EQ(original, reread);
            EXPECT_TRUE(sha256_valid_digest_file(opts->layer_data_path, opts->compressed_digest));
            auto diffId = opts->parent == nullptr ? sha256_full_gzip_digest(opts->layer_data_path)
                                                  : sha256_full_file_digest(opts->layer_data_path);
            EXPECT_STREQ(opts->uncompress_digest, diffId);
            free(diffId);
            return 0;
        });
    ASSERT_EQ(0, Load());
    CheckManifest(first, second);
}

TEST_F(OciLoad, RechecksNextLayerAfterPreflight)
{
    ExpectSecondLayerFailure(ChangeInput, "Invalid DiffID");
}

TEST_F(OciLoad, LayerArrayAllocationFailureStopsBeforeStorage)
{
    g_fault = LoadFault::LAYER_ARRAY;
    EXPECT_CALL(storage, StorageIncHoldRefs(_)).Times(0);
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).Times(0);
    EXPECT_CALL(storage, StorageDecHoldRefs(_)).Times(0);
    EXPECT_CALL(storage, StorageLayerChainDelete(_)).Times(0);
    EXPECT_NE(0, Load());
    ASSERT_NE(nullptr, g_isulad_errmsg);
    EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find("Failed to allocate image layers"));
}

TEST_F(OciLoad, FirstLayerCreateFailureHasNothingToRollBack)
{
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).WillOnce(Return(-1));
    EXPECT_CALL(storage, StorageImgCreate(_, _, _, _)).Times(0);
    EXPECT_CALL(storage, StorageDecHoldRefs(_)).Times(0);
    EXPECT_CALL(storage, StorageLayerChainDelete(_)).Times(0);
    EXPECT_NE(0, Load());
}

TEST_F(OciLoad, SecondLayerCreateFailureRollsBackFirstLayer)
{
    std::string created;
    EXPECT_CALL(storage, StorageImgCreate(_, _, _, _)).Times(0);
    testing::InSequence sequence;
    EXPECT_CALL(storage, StorageLayerCreate(_, _))
        .WillOnce(testing::DoAll(testing::SaveArg<0>(&created), Return(0)))
        .WillOnce(Return(-1));
    ExpectRollbackFrom(created);
    EXPECT_NE(0, Load());
}

TEST_F(OciLoad, SecondSnapshotOutOfSpaceRollsBackFirstLayer)
{
    ExpectSecondLayerFailure(
        [](const std::string &) {
            g_fault = LoadFault::SNAPSHOT_WRITE;
        },
        "Failed to snapshot layer");
    ASSERT_NE(nullptr, g_isulad_errmsg);
    EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find(std::strerror(ENOSPC)));
}

TEST_F(OciLoad, SecondSnapshotOpenFailureRollsBackFirstLayer)
{
    struct rlimit saved {};
    ASSERT_EQ(0, getrlimit(RLIMIT_NOFILE, &saved));
    std::string created;
    EXPECT_CALL(storage, StorageImgCreate(_, _, _, _)).Times(0);
    testing::InSequence sequence;
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).WillOnce([&](const char *id, storage_layer_create_opts_t *) {
        created = id;
        // The source fd has been closed. Leave one free slot for the next source, none for its snapshot.
        const int slot = open("/dev/null", O_RDONLY | O_CLOEXEC);
        EXPECT_GE(slot, 0);
        if (slot < 0) {
            return -1;
        }
        EXPECT_EQ(0, close(slot));
        auto limit = saved;
        limit.rlim_cur = static_cast<rlim_t>(slot) + 1;
        EXPECT_EQ(0, setrlimit(RLIMIT_NOFILE, &limit));
        return 0;
    });
    EXPECT_CALL(storage, StorageDecHoldRefs(_)).WillOnce([&](const char *id) {
        EXPECT_EQ(0, setrlimit(RLIMIT_NOFILE, &saved));
        EXPECT_EQ(created, id);
        return 0;
    });
    EXPECT_CALL(storage, StorageLayerChainDelete(_)).WillOnce([&created](const char *id) {
        EXPECT_EQ(created, id);
        return 0;
    });
    const int ret = Load();
    // Restore the limit even if the cleanup callback was unexpectedly skipped.
    ASSERT_EQ(0, setrlimit(RLIMIT_NOFILE, &saved));
    EXPECT_NE(0, ret);
    ASSERT_NE(nullptr, g_isulad_errmsg);
    const std::string error(g_isulad_errmsg);
    EXPECT_NE(std::string::npos, error.find("Failed to snapshot layer"));
    EXPECT_NE(std::string::npos, error.find(std::strerror(EMFILE)));
}

TEST_F(OciLoad, ImageCreationFailureRollsBackFromLastRegisteredLayer)
{
    std::string top;
    testing::InSequence sequence;
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).WillOnce(Return(0));
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).WillOnce([&top](const char *id, storage_layer_create_opts_t *) {
        top = id;
        return 0;
    });
    EXPECT_CALL(storage, StorageDecHoldRefs(_)).WillOnce(Return(0));
    EXPECT_CALL(storage, StorageImgCreate(_, _, _, _)).WillOnce(Return(-1));
    EXPECT_CALL(storage, StorageGetImgTopLayer(_)).WillOnce(Return(nullptr));
    ExpectRollbackFrom(top);
    EXPECT_NE(0, Load());
}

TEST_F(OciLoad, RejectsNewInodeWithIdenticalContent)
{
    ExpectSecondLayerFailure(
        [](const std::string &path) {
            // Create the copy while the original inode is still in use.
            const auto copy = path + ".copy";
            ASSERT_EQ(0, util_copy_file(path.c_str(), copy.c_str(), S_IRUSR | S_IWUSR));
            ASSERT_EQ(0, std::rename(copy.c_str(), path.c_str()));
        },
        "Layer file changed before registration");
}

TEST_F(OciLoad, RejectsSizeChangeOnSameInode)
{
    ExpectSecondLayerFailure(
        [](const std::string &path) {
            std::ofstream file(path, std::ios::binary | std::ios::app);
            file.put('X');
            file.close();
            ASSERT_TRUE(file.good());
        },
        "Layer file changed before registration");
}

TEST_F(OciLoad, FailedRegistrationPreservesReusedParent)
{
    struct layer parent {};
    std::string held;
    EXPECT_CALL(storage, StorageIncHoldRefs(_))
        .WillOnce([&held](const char *id) {
            held = id;
            return 0;
        })
        .WillOnce(Return(-1));
    EXPECT_CALL(storage, StorageLayerGet(_)).WillOnce(Return(&parent));
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).WillOnce(Return(-1));
    EXPECT_CALL(storage, StorageDecHoldRefs(_)).WillOnce([&held](const char *id) {
        EXPECT_EQ(held, id);
        return 0;
    });
    EXPECT_CALL(storage, StorageLayerChainDelete(_)).Times(0);
    EXPECT_NE(0, Load());
}

TEST_F(OciLoad, BadDiffIdReleasesReusedLayer)
{
    struct layer parent {};
    EXPECT_CALL(storage, StorageLayerGet(_)).WillOnce(Return(&parent));
    std::string held;
    EXPECT_CALL(storage, StorageIncHoldRefs(_))
        .WillOnce([&held](const char *id) {
            held = id;
            ChangeInput(g_layerDir + "/next.tar");
            return 0;
        })
        .WillOnce(Return(-1));
    EXPECT_CALL(storage, StorageDecHoldRefs(_)).WillOnce([&held](const char *id) {
        EXPECT_EQ(held, id);
        return 0;
    });
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).Times(0);
    EXPECT_CALL(storage, StorageLayerChainDelete(_)).Times(0);
    EXPECT_NE(0, Load());
    ASSERT_NE(nullptr, g_isulad_errmsg);
    EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find("Invalid DiffID"));
}

TEST_F(OciLoad, FailedPreflightReleasesReusedLayer)
{
    std::string held;
    EXPECT_CALL(storage, StorageIncHoldRefs(_))
        .WillOnce([&held](const char *id) {
            held = id;
            EXPECT_EQ(0, std::remove((g_layerDir + "/next.tar").c_str()));
            return 0;
        })
        .WillOnce(Return(-1));
    EXPECT_CALL(storage, StorageDecHoldRefs(_)).WillOnce([&held](const char *id) {
        EXPECT_EQ(held, id);
        return 0;
    });
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).Times(0);
    EXPECT_CALL(storage, StorageLayerChainDelete(_)).Times(0);
    EXPECT_NE(0, Load());
}

TEST_F(OciLoad, InvalidLaterLayerFailsBeforeAnyWrite)
{
    EXPECT_CALL(storage, StorageIncHoldRefs(_)).WillOnce([](const char *) {
        ChangeInput(g_layerDir + "/next.tar");
        return -1;
    });
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).Times(0);
    EXPECT_CALL(storage, StorageLayerChainDelete(_)).Times(0);
    EXPECT_NE(0, Load());
    ASSERT_NE(nullptr, g_isulad_errmsg);
    EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find("Invalid DiffID"));
}

TEST_F(OciLoad, AllLayersReusedWithoutArchiveFiles)
{
    Blob blobs[K_DEFAULT_LAYER_COUNT];
    struct layer cached[K_DEFAULT_LAYER_COUNT] {};
    CaptureManifest();
    EXPECT_CALL(storage, StorageIncHoldRefs(_))
        .WillOnce([&](const char *) {
            const std::string paths[K_DEFAULT_LAYER_COUNT] = { g_layerDir + "/first.gz", g_layerDir + "/next.tar" };
            for (size_t i = 0; i < K_DEFAULT_LAYER_COUNT; i++) {
                const char *path = paths[i].c_str();
                std::unique_ptr<char, decltype(&free)> digest(sha256_full_file_digest(path), free);
                if (!digest) {
                    return -1;
                }
                blobs[i].digest = digest.get();
                blobs[i].size = util_file_size(path);
                cached[i].compressed_digest = &blobs[i].digest[0];
                cached[i].compress_size = blobs[i].size;
                EXPECT_EQ(0, std::remove(path));
            }
            return 0;
        })
        .WillOnce(Return(0));
    EXPECT_CALL(storage, StorageLayerGet(_)).WillOnce(Return(&cached[0])).WillOnce(Return(&cached[1]));
    EXPECT_CALL(storage, StorageDecHoldRefs(_)).Times(K_DEFAULT_LAYER_COUNT).WillRepeatedly(Return(0));
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).Times(0);
    EXPECT_CALL(storage, StorageLayerChainDelete(_)).Times(0);
    ASSERT_EQ(0, Load());
    CheckManifest(blobs[0], blobs[1]);
}

TEST_F(OciLoad, LegacyLayerSizesRequireMatchingBlobs)
{
    Blob first;
    Blob second;
    struct layer cached[K_DEFAULT_LAYER_COUNT] {};
    CaptureManifest();
    EXPECT_CALL(storage, StorageIncHoldRefs(_))
        .WillOnce([&](const char *) {
            const auto gzip = g_layerDir + "/first.gz";
            const auto plain = g_layerDir + "/next.tar";
            std::unique_ptr<char, decltype(&free)> d1(sha256_full_file_digest(gzip.c_str()), free);
            std::unique_ptr<char, decltype(&free)> d2(sha256_full_file_digest(plain.c_str()), free);
            if (!d1 || !d2) {
                return -1;
            }
            first.digest = d1.get();
            first.size = util_file_size(gzip.c_str());
            second.digest = d2.get();
            cached[0].compressed_digest = &first.digest[0];
            // The second record has a size but no blob digest. Its input no longer matches.
            cached[1].compress_size = util_file_size(plain.c_str());
            ChangeInput(plain);
            return 0;
        })
        .WillOnce(Return(0));
    EXPECT_CALL(storage, StorageLayerGet(_)).WillOnce(Return(&cached[0])).WillOnce(Return(&cached[1]));
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).Times(0);
    ASSERT_EQ(0, Load());
    CheckManifest(first, second);
}

TEST_F(OciLoad, MoreLayersThanAvailableDescriptors)
{
    constexpr int kLayerCount = 24;
    constexpr rlim_t kFdLimit = 16;
    struct rlimit saved {};
    ASSERT_EQ(0, getrlimit(RLIMIT_NOFILE, &saved));
    struct rlimit limit = saved;
    if (limit.rlim_cur > kFdLimit) {
        limit.rlim_cur = kFdLimit;
    }
    EXPECT_CALL(storage, StorageLayerCreate(_, _)).Times(kLayerCount).WillRepeatedly(Return(0));
    EXPECT_CALL(storage, StorageDecHoldRefs(_)).Times(kLayerCount).WillRepeatedly(Return(0));
    EXPECT_CALL(storage, StorageLayerChainDelete(_)).Times(0);
    ASSERT_EQ(0, setrlimit(RLIMIT_NOFILE, &limit));
    const int ret = Load(kLayerCount);
    ASSERT_EQ(0, setrlimit(RLIMIT_NOFILE, &saved));
    EXPECT_EQ(0, ret);
}

TEST_F(OciLoad, RollbackKeepsReusedParentHeldAndPreservesLoadError)
{
    struct layer parent {};
    std::string base;
    std::string top;
    testing::InSequence sequence;
    EXPECT_CALL(storage, StorageIncHoldRefs(_))
        .WillOnce(testing::DoAll(testing::SaveArg<0>(&base), Return(0)))
        .WillOnce(Return(-1));
    EXPECT_CALL(storage, StorageLayerGet(_)).WillOnce(Return(&parent));
    EXPECT_CALL(storage, StorageLayerCreate(_, _))
        .WillOnce(testing::DoAll(testing::SaveArg<0>(&top), Return(0)));
    EXPECT_CALL(storage, StorageImgCreate(_, _, _, _)).WillOnce(Return(-1));
    EXPECT_CALL(storage, StorageGetImgTopLayer(_)).WillOnce(Return(nullptr));
    EXPECT_CALL(storage, StorageDecHoldRefs(_)).WillOnce([&](const char *id) {
        EXPECT_EQ(top, id);
        return 0;
    });
    EXPECT_CALL(storage, StorageLayerChainDelete(_)).WillOnce([&](const char *id) {
        EXPECT_EQ(top, id);
        isulad_set_error_message("rollback failed");
        return -1;
    });
    EXPECT_CALL(storage, StorageDecHoldRefs(_)).WillOnce([&](const char *id) {
        EXPECT_EQ(base, id);
        return 0;
    });
    EXPECT_NE(0, Load());
    ASSERT_NE(nullptr, g_isulad_errmsg);
    EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find("error register image"));
}
