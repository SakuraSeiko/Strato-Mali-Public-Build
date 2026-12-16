// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <vfs/os_backing.h>
#include <vfs/rom_filesystem.h>
#include "loader.h"

namespace skyline::loader::mods {
    namespace fs = std::filesystem;

    class ExeFsOverlay final : public vfs::FileSystem {
        std::shared_ptr<vfs::FileSystem> base;
        std::map<std::string, fs::path> overrides;

      protected:
        std::shared_ptr<vfs::Backing> OpenFileImpl(const std::string &path, vfs::Backing::Mode mode) override {
            auto file = overrides.find(path);
            if (file == overrides.end()) return base->OpenFileUnchecked(path, mode);
            if (mode.write) throw exception("ExeFS mod files are read-only");
            const int fd = open(file->second.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            if (fd < 0) throw exception("Cannot read ExeFS mod {}", path);
            return std::make_shared<vfs::OsBacking>(fd, true);
        }
        std::optional<vfs::Directory::EntryType> GetEntryTypeImpl(const std::string &path) override {
            if (overrides.contains(path)) return vfs::Directory::EntryType::File;
            return base->GetEntryType(path);
        }
        std::shared_ptr<vfs::Directory> OpenDirectoryImpl(const std::string &path, vfs::Directory::ListMode mode) override {
            return base->OpenDirectoryUnchecked(path, mode);
        }

      public:
        ExeFsOverlay(std::shared_ptr<vfs::FileSystem> base, std::map<std::string, fs::path> overrides)
            : base(std::move(base)), overrides(std::move(overrides)) {}
    };

    class RomFsOverlayBacking final : public vfs::Backing {
        struct Segment {
            size_t offset;
            std::shared_ptr<vfs::Backing> file;
        };
        struct IndexedRomFs {
            std::shared_ptr<vfs::Backing> backing;
            size_t backingSize{};
            vfs::RomFileSystem::RomFsHeader header{};
            std::map<std::string, size_t> fileEntries;
            std::map<size_t, std::array<u8, 16>> tablePatches;
            std::vector<Segment> segments;
            size_t currentSize{};
        };

        std::shared_ptr<vfs::Backing> original;
        const size_t originalSize;
        IndexedRomFs baseIndex;
        std::map<u64, IndexedRomFs> dlcIndices;

        static std::string ReadName(const std::shared_ptr<vfs::Backing> &backing, size_t backingSize, size_t pos, u32 len) {
            if (len > 4096 || pos > backingSize || len > backingSize - pos)
                throw exception("Invalid RomFS entry name");
            std::string name(len, '\0');
            if (len && backing->ReadUnchecked(span(reinterpret_cast<u8 *>(name.data()), len), pos) != len)
                throw exception("Cannot read RomFS entry name");
            return name;
        }

        static void IndexFiles(
            IndexedRomFs &target,
            u32 offset,
            const std::string &prefix,
            std::set<u32> &visitedFiles
        ) {
            while (offset != 0xFFFFFFFF) {
                if (!visitedFiles.insert(offset).second) throw exception("Cyclic RomFS file table");
                const auto pos = target.header.fileMetaTableOffset + offset;
                if (pos > target.backingSize || sizeof(vfs::RomFileSystem::RomFsFileEntry) > target.backingSize - pos)
                    throw exception("Invalid RomFS file table");
                const auto entry = target.backing->Read<vfs::RomFileSystem::RomFsFileEntry>(pos);
                const auto name = ReadName(target.backing, target.backingSize, pos + sizeof(entry), entry.nameSize);
                if (!name.empty()) target.fileEntries.emplace(prefix.empty() ? name : prefix + "/" + name, pos);
                offset = entry.siblingOffset;
            }
        }

        static void IndexDirs(
            IndexedRomFs &target,
            u32 offset,
            const std::string &parent,
            std::set<u32> &visitedDirs,
            std::set<u32> &visitedFiles,
            size_t depth = 0
        ) {
            if (depth > 64) throw exception("RomFS directory depth exceeded");
            while (offset != 0xFFFFFFFF) {
                if (!visitedDirs.insert(offset).second) throw exception("Cyclic RomFS directory table");
                const auto pos = target.header.dirMetaTableOffset + offset;
                if (pos > target.backingSize || sizeof(vfs::RomFileSystem::RomFsDirectoryEntry) > target.backingSize - pos)
                    throw exception("Invalid RomFS directory table");
                const auto entry = target.backing->Read<vfs::RomFileSystem::RomFsDirectoryEntry>(pos);
                const auto name = ReadName(target.backing, target.backingSize, pos + sizeof(entry), entry.nameSize);
                const auto path = name.empty() ? parent : (parent.empty() ? name : parent + "/" + name);
                if (entry.fileOffset != 0xFFFFFFFF) IndexFiles(target, entry.fileOffset, path, visitedFiles);
                if (entry.childOffset != 0xFFFFFFFF) IndexDirs(target, entry.childOffset, path, visitedDirs, visitedFiles, depth + 1);
                offset = entry.siblingOffset;
            }
        }

        static void InitIndex(IndexedRomFs &target, const std::shared_ptr<vfs::Backing> &backing) {
            target.backing = backing;
            target.backingSize = backing->size;
            target.currentSize = backing->size;
            target.header = backing->Read<vfs::RomFileSystem::RomFsHeader>();
            if (target.header.headerSize != sizeof(target.header) ||
                target.header.dirMetaTableOffset > target.backingSize ||
                target.header.fileMetaTableOffset > target.backingSize)
                throw exception("Invalid RomFS header for mod overlay");
            std::set<u32> visitedDirs;
            std::set<u32> visitedFiles;
            IndexDirs(target, 0, "", visitedDirs, visitedFiles);
        }

        static size_t ReadFromIndex(const IndexedRomFs &target, span<u8> output, size_t offset) {
            if (offset >= target.currentSize) return 0;
            const size_t length = std::min(output.size(), target.currentSize - offset);
            size_t done = 0;
            if (offset < target.backingSize) {
                const size_t amount = std::min(length, target.backingSize - offset);
                if (target.backing->ReadUnchecked(output.subspan(0, amount), offset) != amount) return 0;
                done = amount;
            }
            while (done < length) {
                const size_t absolute = offset + done;
                auto segment = std::find_if(target.segments.begin(), target.segments.end(), [absolute](const Segment &s) {
                    return absolute >= s.offset && absolute - s.offset < s.file->size;
                });
                if (segment == target.segments.end()) return done;
                const size_t relative = absolute - segment->offset;
                const size_t amount = std::min(length - done, segment->file->size - relative);
                if (segment->file->ReadUnchecked(output.subspan(done, amount), relative) != amount) return done;
                done += amount;
            }
            for (const auto &[patchStart, bytes] : target.tablePatches) {
                if (patchStart >= offset + length || patchStart + bytes.size() <= offset) continue;
                const size_t begin = std::max(patchStart, offset);
                const size_t end = std::min(patchStart + bytes.size(), offset + length);
                std::memcpy(output.data() + begin - offset, bytes.data() + begin - patchStart, end - begin);
            }
            return length;
        }

        static bool ApplyPatchToIndex(
            IndexedRomFs &target,
            const std::string &name,
            const fs::path &filePath,
            bool logApplied
        ) {
            const auto found = target.fileEntries.find(name);
            if (found == target.fileEntries.end()) return false;
            const int fd = open(filePath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            if (fd < 0) {
                LOGW("Cannot open RomFS mod: {}", name);
                return false;
            }
            auto source = std::make_shared<vfs::OsBacking>(fd, true);
            if (!source->size || source->size > (1ULL << 32)) {
                LOGW("Skipping invalid RomFS mod file: {}", name);
                return false;
            }
            if (target.currentSize < target.header.dataOffset || target.currentSize > SIZE_MAX - source->size)
                throw exception("RomFS mod overlay overflow");
            const u64 relativeOffset = target.currentSize - target.header.dataOffset;
            const u64 fileSize = source->size;
            std::array<u8, 16> patch{};
            std::memcpy(patch.data(), &relativeOffset, sizeof(relativeOffset));
            std::memcpy(patch.data() + 8, &fileSize, sizeof(fileSize));
            target.tablePatches.emplace(found->second + offsetof(vfs::RomFileSystem::RomFsFileEntry, offset), patch);
            target.segments.push_back({target.currentSize, source});
            target.currentSize += source->size;
            if (logApplied) LOGI("Applied RomFS mod file: {}", name);
            return true;
        }

        class DlcRomFsBacking final : public vfs::Backing {
            IndexedRomFs &index;

          protected:
            size_t ReadImpl(span<u8> output, size_t offset) override {
                return ReadFromIndex(index, output, offset);
            }

          public:
            explicit DlcRomFsBacking(IndexedRomFs &idx)
                : vfs::Backing({true, false, false}, idx.currentSize), index(idx) {}
        };

      protected:
        size_t ReadImpl(span<u8> output, size_t offset) override {
            return ReadFromIndex(baseIndex, output, offset);
        }

      public:
        RomFsOverlayBacking(
            std::shared_ptr<vfs::Backing> original,
            const std::map<std::string, fs::path> &baseReplacements,
            const std::map<u64, std::map<std::string, fs::path>> &dlcReplacements,
            std::map<u64, std::shared_ptr<vfs::Backing>> &dlcRomFsMap
        ) : vfs::Backing({true, false, false}, original->size),
            original(std::move(original)),
            originalSize(size) {
            InitIndex(baseIndex, this->original);

            for (auto &[dlcId, dlcBacking] : dlcRomFsMap) {
                if (!dlcBacking) continue;
                IndexedRomFs idx;
                InitIndex(idx, dlcBacking);
                dlcIndices.emplace(dlcId, std::move(idx));
            }

            for (const auto &[name, filePath] : baseReplacements) {
                if (!ApplyPatchToIndex(baseIndex, name, filePath, true)) {
                    LOGW("RomFS mod path does not exist in base game: {}", name);
                }
            }

            for (const auto &[dlcId, files] : dlcReplacements) {
                auto dlcIt = dlcIndices.find(dlcId);
                if (dlcIt == dlcIndices.end()) {
                    for (const auto &[name, _] : files) {
                        LOGW("DLC {:016X} RomFS not loaded for mod file: {}", dlcId, name);
                    }
                    continue;
                }
                for (const auto &[name, filePath] : files) {
                    if (!ApplyPatchToIndex(dlcIt->second, name, filePath, true)) {
                        LOGW("RomFS mod path does not exist in DLC {:016X}: {}", dlcId, name);
                    }
                }
            }

            size = baseIndex.currentSize;

            for (auto &[dlcId, dlcBacking] : dlcRomFsMap) {
                if (!dlcBacking) continue;
                auto dlcIt = dlcIndices.find(dlcId);
                if (dlcIt != dlcIndices.end() && !dlcIt->second.tablePatches.empty()) {
                    dlcBacking = std::make_shared<DlcRomFsBacking>(dlcIt->second);
                }
            }
        }

        size_t PatchCount() const {
            size_t count = baseIndex.tablePatches.size();
            for (const auto &[_, dlcIdx] : dlcIndices) count += dlcIdx.tablePatches.size();
            return count;
        }
    };

    inline void LoadMods(Loader &loader, const std::string &publicFilesPath) {
        if (!loader.programId) return;
        const fs::path rootPath = !loader.modsRootPath.empty() ? fs::path(loader.modsRootPath) : fs::path(publicFilesPath);
        loader.modsRootPath = rootPath.string();
        std::map<std::string, fs::path> exeFsReplacements;
        std::map<std::string, fs::path> baseRomFsReplacements;
        std::map<u64, std::map<std::string, fs::path>> dlcRomFsReplacements;
        unsigned cheats = 0;

        auto collectFromDir = [&](
            const fs::path &contentDir,
            std::map<std::string, fs::path> &targetRomFs
        ) {
            if (!fs::is_directory(contentDir) || fs::is_symlink(contentDir)) return;
            for (const std::string type : {"romfs", "exefs", "cheats"}) {
                const auto directory = contentDir / type;
                if (!fs::is_directory(directory) || fs::is_symlink(directory)) continue;
                for (const auto &entry : fs::recursive_directory_iterator(directory, fs::directory_options::skip_permission_denied)) {
                    if (!entry.is_regular_file() || entry.is_symlink()) continue;
                    const auto relative = entry.path().lexically_relative(directory).generic_string();
                    if (relative.empty() || relative.starts_with("..")) continue;
                    if (type == "romfs") targetRomFs[relative] = entry.path();
                    else if (type == "exefs") {
                        if (relative == "main" || relative == "rtld" || relative == "sdk" ||
                            relative == "main.npdm" || relative.starts_with("subsdk"))
                            exeFsReplacements[relative] = entry.path();
                    } else cheats++;
                }
            }
        };

        auto scanTitleMods = [&](const fs::path &titleModsRoot, std::map<std::string, fs::path> &targetRomFs) {
            if (!fs::is_directory(titleModsRoot) || fs::is_symlink(titleModsRoot)) return;
            std::vector<fs::path> mods;
            for (const auto &item : fs::directory_iterator(titleModsRoot)) {
                if (item.is_directory() && !item.is_symlink() && !item.path().filename().string().empty() &&
                    item.path().filename().string().front() != '.' && !fs::exists(item.path() / ".disabled")) {
                    mods.emplace_back(item.path());
                }
            }
            std::sort(mods.begin(), mods.end());
            for (const auto &mod : mods) collectFromDir(mod, targetRomFs);
        };

        try {
            const auto titleHex = fmt::format("{:016X}", loader.programId);
            scanTitleMods(rootPath / "mods" / titleHex, baseRomFsReplacements);
            collectFromDir(rootPath / "atmosphere" / "contents" / titleHex, baseRomFsReplacements);

            for (const auto &[dlcId, _] : loader.addOnContent) {
                const auto dlcHex = fmt::format("{:016X}", dlcId);
                scanTitleMods(rootPath / "mods" / dlcHex, dlcRomFsReplacements[dlcId]);
                collectFromDir(rootPath / "atmosphere" / "contents" / dlcHex, dlcRomFsReplacements[dlcId]);
            }

            loader.modExeFsOverrides = std::move(exeFsReplacements);
            const bool hasAnyRomFs = !baseRomFsReplacements.empty() ||
                                   std::any_of(dlcRomFsReplacements.begin(), dlcRomFsReplacements.end(),
                                                [](const auto &pair) { return !pair.second.empty(); });
            if (hasAnyRomFs && loader.romFs) {
                auto overlay = std::make_shared<RomFsOverlayBacking>(
                    loader.romFs,
                    baseRomFsReplacements,
                    dlcRomFsReplacements,
                    loader.addOnContent
                );
                if (overlay->PatchCount()) loader.romFs = std::move(overlay);
            }
            if (cheats) LOGW("{} cheat text files found; guest-memory cheat execution is not yet supported", cheats);
        } catch (const std::exception &error) {
            LOGW("Cannot load game mods; continuing without remaining overrides: {}", error.what());
        }
    }
}
