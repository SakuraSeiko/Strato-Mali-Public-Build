// SPDX-License-Identifier: MPL-2.0
// Copyright © 2020 Skyline Team and Contributors (https://github.com/skyline-emu/)

#include <array>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>
#include <lz4.h>
#include <nce.h>
#include <kernel/types/KProcess.h>
#include <boost/regex/v5/regex.hpp>
#include "nso.h"

namespace skyline::loader {
    namespace {
        namespace fs = std::filesystem;

        std::string BuildIdToHex(const std::array<u64, 4> &buildId) {
            std::string out;
            out.reserve(64);
            for (u64 word : buildId) {
                out += fmt::format("{:016X}", word);
            }
            return out;
        }

        void ApplyIpsPatch(const fs::path &ipsPath, std::vector<u8> &textBuf, std::vector<u8> &roBuf, std::vector<u8> &dataBuf) {
            std::ifstream in(ipsPath, std::ios::binary);
            if (!in) return;
            std::vector<u8> ips((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            if (ips.size() < 8 || std::memcmp(ips.data(), "PATCH", 5) != 0) return;

            const u64 roStart = textBuf.size();
            const u64 dataStart = roStart + roBuf.size();
            const u64 totalEnd = dataStart + dataBuf.size();

            auto writeByte = [&](u64 addr, u8 val) {
                if (addr < roStart && addr < textBuf.size()) {
                    textBuf[static_cast<size_t>(addr)] = val;
                } else if (addr >= roStart && addr < dataStart && (addr - roStart) < roBuf.size()) {
                    roBuf[static_cast<size_t>(addr - roStart)] = val;
                } else if (addr >= dataStart && addr < totalEnd && (addr - dataStart) < dataBuf.size()) {
                    dataBuf[static_cast<size_t>(addr - dataStart)] = val;
                }
            };

            size_t pos = 5;
            while (pos + 3 <= ips.size()) {
                if (ips[pos] == 'E' && ips[pos + 1] == 'O' && ips[pos + 2] == 'F') break;
                if (pos + 5 > ips.size()) break;

                const u64 offset = (static_cast<u64>(ips[pos]) << 16) |
                                   (static_cast<u64>(ips[pos + 1]) << 8) |
                                   static_cast<u64>(ips[pos + 2]);
                const u16 size = static_cast<u16>((static_cast<u16>(ips[pos + 3]) << 8) |
                                                  static_cast<u16>(ips[pos + 4]));
                pos += 5;

                if (size == 0) {
                    if (pos + 3 > ips.size()) break;
                    const u16 rleLen = static_cast<u16>((static_cast<u16>(ips[pos]) << 8) |
                                                        static_cast<u16>(ips[pos + 1]));
                    const u8 val = ips[pos + 2];
                    pos += 3;
                    for (u16 i = 0; i < rleLen; ++i) writeByte(offset + i, val);
                } else {
                    if (pos + size > ips.size()) break;
                    for (u16 i = 0; i < size; ++i) writeByte(offset + i, ips[pos + i]);
                    pos += size;
                }
            }
        }
    }

    NsoLoader::NsoLoader(std::shared_ptr<vfs::Backing> pBacking) : backing(std::move(pBacking)) {
        u32 magic{backing->Read<u32>()};

        if (magic != util::MakeMagic<u32>("NSO0"))
            throw exception("Invalid NSO magic! 0x{0:X}", magic);
    }

    std::vector<u8> NsoLoader::GetSegment(const std::shared_ptr<vfs::Backing> &backing, const NsoSegmentHeader &segment, u32 compressedSize) {
        std::vector<u8> outputBuffer(segment.decompressedSize);

        if (compressedSize) {
            std::vector<u8> compressedBuffer(compressedSize);
            backing->Read(compressedBuffer, segment.fileOffset);

            LZ4_decompress_safe(reinterpret_cast<char *>(compressedBuffer.data()), reinterpret_cast<char *>(outputBuffer.data()), static_cast<int>(compressedSize), static_cast<int>(segment.decompressedSize));
        } else {
            backing->Read(outputBuffer, segment.fileOffset);
        }

        return outputBuffer;
    }

    Loader::ExecutableLoadInfo NsoLoader::LoadNso(Loader *loader, const std::shared_ptr<vfs::Backing> &backing, const std::shared_ptr<kernel::type::KProcess> &process, const DeviceState &state, size_t offset, const std::string &name, bool dynamicallyLinked) {
        auto header{backing->Read<NsoHeader>()};

        if (header.magic != util::MakeMagic<u32>("NSO0"))
            throw exception("Invalid NSO magic! 0x{0:X}", header.magic);

        Executable executable{};

        executable.text.contents = GetSegment(backing, header.text, header.flags.textCompressed ? header.textCompressedSize : 0);
        executable.text.contents.resize(util::AlignUp(executable.text.contents.size(), constant::PageSize));
        executable.text.offset = header.text.memoryOffset;

        executable.ro.contents = GetSegment(backing, header.ro, header.flags.roCompressed ? header.roCompressedSize : 0);
        executable.ro.contents.resize(util::AlignUp(executable.ro.contents.size(), constant::PageSize));
        executable.ro.offset = header.ro.memoryOffset;

        executable.data.contents = GetSegment(backing, header.data, header.flags.dataCompressed ? header.dataCompressedSize : 0);
        executable.data.offset = header.data.memoryOffset;

        if (loader && !loader->modsRootPath.empty()) {
            const fs::path patchesDir = fs::path(loader->modsRootPath) / "atmosphere" / "nro_patches";
            if (fs::is_directory(patchesDir)) {
                const std::string targetName = BuildIdToHex(header.buildId) + ".ips";
                for (const auto &entry : fs::directory_iterator(patchesDir)) {
                    if (!entry.is_directory()) continue;
                    const fs::path candidate = entry.path() / targetName;
                    if (fs::is_regular_file(candidate)) {
                        ApplyIpsPatch(candidate, executable.text.contents, executable.ro.contents, executable.data.contents);
                    }
                }
            }
        }

        // Data and BSS are aligned together
        executable.bssSize = util::AlignUp(executable.data.contents.size() + header.bssSize, constant::PageSize) - executable.data.contents.size();

        if (header.dynsym.offset + header.dynsym.size <= header.ro.decompressedSize && header.dynstr.offset + header.dynstr.size <= header.ro.decompressedSize) {
            executable.dynsym = {header.dynsym.offset, header.dynsym.size};
            executable.dynstr = {header.dynstr.offset, header.dynstr.size};
        }

        PrintRoContentsInfo(executable.ro.contents);

        return loader->LoadExecutable(process, state, executable, offset, name, dynamicallyLinked);
    }

    void *NsoLoader::LoadProcessData(const std::shared_ptr<kernel::type::KProcess> &process, const DeviceState &state) {
        state.process->memory.InitializeVmm(memory::AddressSpaceType::AddressSpace39Bit);
        auto loadInfo{LoadNso(this, backing, process, state)};
        state.process->memory.InitializeRegions(span<u8>{loadInfo.base, loadInfo.size});
        return loadInfo.entry;
    }

    void NsoLoader::PrintRoContentsInfo(const std::vector<u8> &contents) {
        const boost::regex moduleRegex(R"([a-z]:[\\/][ -~]{5,}\.nss)", boost::regex::icase);
        const boost::regex fsSdkRegex("sdk_version: ([0-9.]*)");
        const boost::regex sdkMwRegex("SDK MW[ -~]*");

        std::string contentsRaw(contents.begin(), contents.end());
        std::string modulePath;
        if (memcmp(&contents[0], "\x00\x00\x00\x00", 4) == 0) {
            i32 length;
            std::memcpy(&length, &contents[4], sizeof(i32));

            if (length > 0)
                modulePath = reinterpret_cast<const char *>(&contents[4 + sizeof(i32)]);
        }

        if (modulePath.empty()) {
            boost::smatch moduleMatch;
            if (boost::regex_search(contentsRaw, moduleMatch, moduleRegex))
                modulePath = moduleMatch.str();
        }

        LOGI("Module Path: {}", modulePath);

        boost::smatch fsSdkMatch;
        if (boost::regex_search(contentsRaw, fsSdkMatch, fsSdkRegex))
            LOGI("SDK Version: {}", fsSdkMatch[1].str());

        boost::sregex_iterator sdkMwMatchesBegin(contentsRaw.begin(), contentsRaw.end(), sdkMwRegex);
        boost::sregex_iterator sdkMwMatchesEnd;

        if (sdkMwMatchesBegin != sdkMwMatchesEnd) {
            std::string libContent;

            while (sdkMwMatchesBegin != sdkMwMatchesEnd) {
                libContent += sdkMwMatchesBegin->str() + "\n";
                sdkMwMatchesBegin++;
            }

            LOGI("SDK Libraries: {}", libContent);
        }
    }
}
