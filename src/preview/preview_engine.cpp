#include "preview/preview_engine.hpp"
#include <windows.h>
#include <imgui.h>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <format>
#include <fstream>
#include <sstream>

#define STB_IMAGE_IMPLEMENTATION
#include <stb_image.h>

namespace {

bool isImageExt(const std::string& ext) {
    return ext == ".png" || ext == ".jpg" || ext == ".jpeg" || ext == ".bmp" || ext == ".tga" || ext == ".gif" || ext == ".psd";
}

bool isArchiveExt(const std::string& ext) {
    return ext == ".zip" || ext == ".jar" || ext == ".apk" || ext == ".docx" || ext == ".xlsx";
}

bool isPeExt(const std::string& ext) {
    return ext == ".exe" || ext == ".dll" || ext == ".sys" || ext == ".ocx";
}

bool isMarkdownExt(const std::string& ext) {
    return ext == ".md" || ext == ".markdown";
}

bool isTextExt(const std::string& ext) {
    return ext == ".txt" || ext == ".cpp" || ext == ".hpp" || ext == ".c" || ext == ".h" ||
           ext == ".py" || ext == ".json" || ext == ".xml" || ext == ".cmake" ||
           ext == ".log" || ext == ".ini" || ext == ".yaml" || ext == ".yml" || ext == ".csv" ||
           ext == ".bat" || ext == ".sh" || ext == ".rs" || ext == ".go" || ext == ".js" || ext == ".ts" || ext == ".java" ||
           ext == ".gitignore" || ext == ".env" || ext == ".toml";
}

double calcShannonEntropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    size_t counts[256]{};
    for (size_t i = 0; i < len; ++i) counts[data[i]]++;
    double entropy = 0.0;
    double inv = 1.0 / static_cast<double>(len);
    for (size_t c : counts) {
        if (c == 0) continue;
        double p = c * inv;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

DWORD rvaToFileOffset(DWORD rva, const IMAGE_SECTION_HEADER* sections, WORD numSections) {
    for (WORD i = 0; i < numSections; ++i) {
        DWORD start = sections[i].VirtualAddress;
        DWORD size = std::max(sections[i].Misc.VirtualSize, sections[i].SizeOfRawData);
        if (rva >= start && rva < start + size) {
            return (rva - start) + sections[i].PointerToRawData;
        }
    }
    return 0;
}

bool checkDllExistsOnSystem(const std::string& dllName) {
    std::string lower = FsEngine::wideToUtf8(FsEngine::toLowerWide(FsEngine::utf8ToWide(dllName)));
    if (lower.starts_with("api-ms-win-") || lower.starts_with("ext-ms-")) return true;
    std::wstring wname = FsEngine::utf8ToWide(dllName);
    return SearchPathW(nullptr, wname.c_str(), nullptr, 0, nullptr, nullptr) > 0;
}

PeMetadata parsePeFile(const uint8_t* base, size_t size) {
    PeMetadata meta;
    if (size < sizeof(IMAGE_DOS_HEADER)) return meta;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return meta;
    if (static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > size) return meta;

    DWORD peSig = *reinterpret_cast<const DWORD*>(base + dos->e_lfanew);
    if (peSig != IMAGE_NT_SIGNATURE) return meta;

    const auto* fileHdr = reinterpret_cast<const IMAGE_FILE_HEADER*>(base + dos->e_lfanew + sizeof(DWORD));
    switch (fileHdr->Machine) {
        case IMAGE_FILE_MACHINE_AMD64: meta.architecture = "x64 (AMD64)"; break;
        case IMAGE_FILE_MACHINE_I386: meta.architecture = "x86 (32-bit)"; break;
        case IMAGE_FILE_MACHINE_ARM64: meta.architecture = "ARM64"; break;
        default: meta.architecture = std::format("Machine 0x{:04X}", fileHdr->Machine); break;
    }

    std::time_t tt = static_cast<std::time_t>(fileHdr->TimeDateStamp);
    std::tm tmBuf{};
    if (gmtime_s(&tmBuf, &tt) == 0) {
        meta.timestamp = std::format("{:02}.{:02}.{:04} {:02}:{:02} UTC",
                                     tmBuf.tm_mday, tmBuf.tm_mon + 1, tmBuf.tm_year + 1900, tmBuf.tm_hour, tmBuf.tm_min);
    }

    const uint8_t* optPtr = reinterpret_cast<const uint8_t*>(fileHdr) + sizeof(IMAGE_FILE_HEADER);
    if (optPtr + sizeof(WORD) > base + size) return meta;
    WORD magic = *reinterpret_cast<const WORD*>(optPtr);

    DWORD importRva = 0;
    DWORD exportRva = 0;
    WORD subsystem = 0;

    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        if (optPtr + sizeof(IMAGE_OPTIONAL_HEADER64) > base + size) return meta;
        const auto* opt64 = reinterpret_cast<const IMAGE_OPTIONAL_HEADER64*>(optPtr);
        meta.entryPointRva = opt64->AddressOfEntryPoint;
        subsystem = opt64->Subsystem;
        if (opt64->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) {
            importRva = opt64->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        }
        if (opt64->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
            exportRva = opt64->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        }
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        if (optPtr + sizeof(IMAGE_OPTIONAL_HEADER32) > base + size) return meta;
        const auto* opt32 = reinterpret_cast<const IMAGE_OPTIONAL_HEADER32*>(optPtr);
        meta.entryPointRva = opt32->AddressOfEntryPoint;
        subsystem = opt32->Subsystem;
        if (opt32->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) {
            importRva = opt32->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        }
        if (opt32->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
            exportRva = opt32->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        }
    } else {
        return meta;
    }

    switch (subsystem) {
        case IMAGE_SUBSYSTEM_WINDOWS_GUI: meta.subsystem = "Windows GUI"; break;
        case IMAGE_SUBSYSTEM_WINDOWS_CUI: meta.subsystem = "Windows Console (CUI)"; break;
        case IMAGE_SUBSYSTEM_NATIVE: meta.subsystem = "Native / Driver"; break;
        default: meta.subsystem = std::format("Subsystem {}", subsystem); break;
    }

    const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(optPtr + fileHdr->SizeOfOptionalHeader);
    if (reinterpret_cast<const uint8_t*>(sections + fileHdr->NumberOfSections) > base + size) return meta;

    for (WORD i = 0; i < fileHdr->NumberOfSections; ++i) {
        char secName[9]{};
        memcpy(secName, sections[i].Name, 8);
        std::string flags;
        if (sections[i].Characteristics & IMAGE_SCN_MEM_READ) flags += "R";
        if (sections[i].Characteristics & IMAGE_SCN_MEM_WRITE) flags += "W";
        if (sections[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) flags += "X";

        double ent = 0.0;
        DWORD rawOff = sections[i].PointerToRawData;
        DWORD rawSz = sections[i].SizeOfRawData;
        if (rawOff > 0 && rawOff < size) {
            size_t avail = std::min<size_t>(rawSz, size - rawOff);
            ent = calcShannonEntropy(base + rawOff, avail);
        }

        meta.sections.push_back({
            secName,
            sections[i].VirtualAddress,
            sections[i].Misc.VirtualSize,
            rawSz,
            flags,
            ent
        });
    }

    if (importRva != 0) {
        DWORD impOffset = rvaToFileOffset(importRva, sections, fileHdr->NumberOfSections);
        if (impOffset > 0 && impOffset + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= size) {
            const auto* impDesc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + impOffset);
            while (reinterpret_cast<const uint8_t*>(impDesc + 1) <= base + size && impDesc->Name != 0) {
                DWORD nameOff = rvaToFileOffset(impDesc->Name, sections, fileHdr->NumberOfSections);
                if (nameOff > 0 && nameOff < size) {
                    const char* rawName = reinterpret_cast<const char*>(base + nameOff);
                    size_t maxLen = size - nameOff;
                    size_t len = strnlen(rawName, std::min<size_t>(maxLen, 256));
                    std::string dllName(rawName, len);
                    meta.imports.push_back({dllName, checkDllExistsOnSystem(dllName)});
                }
                impDesc++;
            }
        }
    }

    if (exportRva != 0) {
        DWORD expOffset = rvaToFileOffset(exportRva, sections, fileHdr->NumberOfSections);
        if (expOffset > 0 && expOffset + sizeof(IMAGE_EXPORT_DIRECTORY) <= size) {
            const auto* expDir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + expOffset);
            DWORD namesOff = rvaToFileOffset(expDir->AddressOfNames, sections, fileHdr->NumberOfSections);
            if (namesOff > 0 && namesOff + expDir->NumberOfNames * sizeof(DWORD) <= size) {
                const auto* nameRvas = reinterpret_cast<const DWORD*>(base + namesOff);
                DWORD limit = std::min<DWORD>(expDir->NumberOfNames, 200);
                for (DWORD i = 0; i < limit; ++i) {
                    DWORD fnOff = rvaToFileOffset(nameRvas[i], sections, fileHdr->NumberOfSections);
                    if (fnOff > 0 && fnOff < size) {
                        const char* rawFn = reinterpret_cast<const char*>(base + fnOff);
                        size_t len = strnlen(rawFn, std::min<size_t>(size - fnOff, 256));
                        meta.exports.emplace_back(rawFn, len);
                    }
                }
            }
        }
    }

    meta.valid = true;
    return meta;
}

std::vector<ZipEntryInfo> parseZipCentralDirectory(const fs::path& path) {
    std::vector<ZipEntryInfo> entries;
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) return entries;

    std::streamsize fileSize = file.tellg();
    if (fileSize < 22) return entries;

    std::streamsize searchLen = std::min<std::streamsize>(fileSize, 65557);
    file.seekg(fileSize - searchLen);
    std::vector<uint8_t> tail(searchLen);
    file.read(reinterpret_cast<char*>(tail.data()), searchLen);

    int eocdPos = -1;
    for (int i = static_cast<int>(searchLen) - 22; i >= 0; --i) {
        if (tail[i] == 0x50 && tail[i + 1] == 0x4B && tail[i + 2] == 0x05 && tail[i + 3] == 0x06) {
            eocdPos = i;
            break;
        }
    }
    if (eocdPos < 0) return entries;

    uint16_t totalEntries = *reinterpret_cast<uint16_t*>(&tail[eocdPos + 10]);
    uint32_t cdSize = *reinterpret_cast<uint32_t*>(&tail[eocdPos + 12]);
    uint32_t cdOffset = *reinterpret_cast<uint32_t*>(&tail[eocdPos + 16]);

    if (static_cast<std::streamsize>(cdOffset) + static_cast<std::streamsize>(cdSize) > fileSize) return entries;

    file.seekg(cdOffset);
    std::vector<uint8_t> cd(cdSize);
    file.read(reinterpret_cast<char*>(cd.data()), cdSize);

    size_t ptr = 0;
    for (uint16_t i = 0; i < totalEntries && ptr + 46 <= cd.size(); ++i) {
        if (cd[ptr] != 0x50 || cd[ptr + 1] != 0x4B || cd[ptr + 2] != 0x01 || cd[ptr + 3] != 0x02) break;

        uint32_t compSize = *reinterpret_cast<uint32_t*>(&cd[ptr + 20]);
        uint32_t uncompSize = *reinterpret_cast<uint32_t*>(&cd[ptr + 24]);
        uint16_t nameLen = *reinterpret_cast<uint16_t*>(&cd[ptr + 28]);
        uint16_t extraLen = *reinterpret_cast<uint16_t*>(&cd[ptr + 30]);
        uint16_t commentLen = *reinterpret_cast<uint16_t*>(&cd[ptr + 32]);

        if (ptr + 46 + nameLen > cd.size()) break;
        std::string name(reinterpret_cast<char*>(&cd[ptr + 46]), nameLen);
        entries.push_back({std::move(name), compSize, uncompSize});

        ptr += 46 + nameLen + extraLen + commentLen;
    }

    return entries;
}

std::string stripInlineMarkdown(const std::string& line) {
    std::string out;
    out.reserve(line.size());
    for (size_t i = 0; i < line.size(); ++i) {
        if (i + 1 < line.size() && ((line[i] == '*' && line[i + 1] == '*') || (line[i] == '_' && line[i + 1] == '_'))) {
            i++;
            continue;
        }
        if (line[i] == '`') continue;
        out.push_back(line[i]);
    }
    return out;
}

}

PreviewEngine::PreviewEngine(ID3D11Device* device, FsEngine& fsEngine)
    : device_(device), fs_(fsEngine) {}

PreviewEngine::~PreviewEngine() {
    if (worker_.joinable()) {
        worker_.request_stop();
        worker_.join();
    }
    releaseTexture();
}

void PreviewEngine::releaseTexture() {
    if (imageSrv_) {
        imageSrv_->Release();
        imageSrv_ = nullptr;
    }
    imageWidth_ = 0;
    imageHeight_ = 0;
}

void PreviewEngine::clear() {
    if (worker_.joinable()) {
        worker_.request_stop();
        worker_.join();
    }
    std::lock_guard lock(dataMutex_);
    currentPath_.clear();
    activeType_ = PreviewType::None;
    textContent_.clear();
    hexBytes_.clear();
    zipEntries_.clear();
    peInfo_ = {};
    sha256Cache_.clear();
    lineCount_ = 0;
    highlightLine_ = 0;
    tailMode_ = false;
    hasPendingTexture_.store(false);
}

void PreviewEngine::requestPreview(const fs::path& path, int targetLine) {
    if (path == currentPath_) {
        if (targetLine > 0) {
            std::lock_guard lock(dataMutex_);
            highlightLine_ = targetLine;
            scrollToHighlight_ = true;
        }
        return;
    }

    if (worker_.joinable()) {
        worker_.request_stop();
        worker_.join();
    }

    {
        std::lock_guard lock(dataMutex_);
        currentPath_ = path;
        activeType_ = PreviewType::None;
        textContent_.clear();
        hexBytes_.clear();
        zipEntries_.clear();
        peInfo_ = {};
        sha256Cache_.clear();
        lineCount_ = 0;
        hasPendingTexture_.store(false);
        imageZoom_ = 1.0f;
        markdownRawMode_ = false;
        tailMode_ = false;
        highlightLine_ = targetLine;
        scrollToHighlight_ = (targetLine > 0);
    }

    std::error_code ec;
    if (!fs::exists(path, ec) || fs::is_directory(path, ec)) return;

    loading_.store(true);
    worker_ = std::jthread([this, path](std::stop_token st) {
        std::error_code localEc;
        uint64_t fsize = fs::file_size(path, localEc);
        std::string ext = FsEngine::wideToUtf8(FsEngine::toLowerWide(path.extension().wstring()));

        if (isImageExt(ext)) {
            int w = 0, h = 0, channels = 0;
            FILE* f = _wfopen(path.c_str(), L"rb");
            unsigned char* data = nullptr;
            if (f) {
                data = stbi_load_from_file(f, &w, &h, &channels, 4);
                fclose(f);
            }
            if (data && !st.stop_requested()) {
                std::lock_guard lock(dataMutex_);
                fileSize_ = fsize;
                pendingW_ = w;
                pendingH_ = h;
                pendingRgba_.assign(data, data + (w * h * 4));
                activeType_ = PreviewType::Image;
                hasPendingTexture_.store(true);
            }
            if (data) stbi_image_free(data);
            loading_.store(false);
            return;
        }

        if (isArchiveExt(ext)) {
            auto entries = parseZipCentralDirectory(path);
            if (!st.stop_requested()) {
                std::lock_guard lock(dataMutex_);
                fileSize_ = fsize;
                zipEntries_ = std::move(entries);
                activeType_ = PreviewType::Archive;
            }
            loading_.store(false);
            return;
        }

        HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) {
            loading_.store(false);
            return;
        }

        LARGE_INTEGER liSize;
        GetFileSizeEx(hFile, &liSize);
        if (liSize.QuadPart == 0) {
            CloseHandle(hFile);
            std::lock_guard lock(dataMutex_);
            fileSize_ = 0;
            textContent_ = "<Пустой файл>";
            activeType_ = isMarkdownExt(ext) ? PreviewType::Markdown : PreviewType::Text;
            loading_.store(false);
            return;
        }

        HANDLE hMap = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (hMap) {
            SIZE_T maxView = isPeExt(ext) ? static_cast<SIZE_T>(std::min<LONGLONG>(liSize.QuadPart, 16 * 1024 * 1024))
                                          : static_cast<SIZE_T>(std::min<LONGLONG>(liSize.QuadPart, 131072));
            const uint8_t* view = static_cast<const uint8_t*>(MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, maxView));
            if (view && !st.stop_requested()) {
                if (isPeExt(ext)) {
                    PeMetadata meta = parsePeFile(view, maxView);
                    std::lock_guard lock(dataMutex_);
                    fileSize_ = static_cast<uint64_t>(liSize.QuadPart);
                    peInfo_ = std::move(meta);
                    activeType_ = PreviewType::PEBinary;
                } else {
                    bool isMd = isMarkdownExt(ext);
                    bool looksText = isMd || isTextExt(ext);
                    if (!looksText) {
                        size_t checkLen = std::min<size_t>(maxView, 1024);
                        size_t nullCount = 0;
                        for (size_t i = 0; i < checkLen; ++i) {
                            if (view[i] == 0) nullCount++;
                        }
                        looksText = (nullCount == 0);
                    }

                    std::lock_guard lock(dataMutex_);
                    fileSize_ = static_cast<uint64_t>(liSize.QuadPart);
                    if (looksText) {
                        textContent_.assign(reinterpret_cast<const char*>(view), maxView);
                        lineCount_ = std::count(textContent_.begin(), textContent_.end(), '\n') + 1;
                        activeType_ = isMd ? PreviewType::Markdown : PreviewType::Text;
                    } else {
                        size_t hexLen = std::min<size_t>(maxView, 4096);
                        hexBytes_.assign(view, view + hexLen);
                        activeType_ = PreviewType::Hex;
                    }
                }
            }
            if (view) UnmapViewOfFile(view);
            CloseHandle(hMap);
        }
        CloseHandle(hFile);
        loading_.store(false);
    });
}

void PreviewEngine::pollTailUpdate() {
    if (!tailMode_ || activeType_ != PreviewType::Text || currentPath_.empty()) return;

    auto now = std::chrono::steady_clock::now();
    if (std::chrono::duration_cast<std::chrono::milliseconds>(now - lastTailPoll_).count() < 200) return;
    lastTailPoll_ = now;

    HANDLE hFile = CreateFileW(currentPath_.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return;

    LARGE_INTEGER liSize;
    if (GetFileSizeEx(hFile, &liSize)) {
        uint64_t newSize = static_cast<uint64_t>(liSize.QuadPart);
        if (newSize > fileSize_) {
            uint64_t delta = std::min<uint64_t>(newSize - fileSize_, 65536);
            LARGE_INTEGER seekPos;
            seekPos.QuadPart = static_cast<LONGLONG>(newSize - delta);
            SetFilePointerEx(hFile, seekPos, nullptr, FILE_BEGIN);

            std::string appended(delta, '\0');
            DWORD readBytes = 0;
            if (ReadFile(hFile, appended.data(), static_cast<DWORD>(delta), &readBytes, nullptr) && readBytes > 0) {
                appended.resize(readBytes);
                textContent_ += appended;
                if (textContent_.size() > 262144) {
                    textContent_.erase(0, textContent_.size() - 262144);
                }
                lineCount_ = std::count(textContent_.begin(), textContent_.end(), '\n') + 1;
                scrollToBottom_ = true;
            }
            fileSize_ = newSize;
        } else if (newSize < fileSize_) {
            fileSize_ = newSize;
            textContent_.clear();
        }
    }
    CloseHandle(hFile);
}

void PreviewEngine::updateGpuResources() {
    if (!hasPendingTexture_.load() || !device_) return;

    std::lock_guard lock(dataMutex_);
    if (!hasPendingTexture_.load()) return;

    releaseTexture();

    D3D11_TEXTURE2D_DESC desc{};
    desc.Width = pendingW_;
    desc.Height = pendingH_;
    desc.MipLevels = 1;
    desc.ArraySize = 1;
    desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    desc.SampleDesc.Count = 1;
    desc.Usage = D3D11_USAGE_DEFAULT;
    desc.BindFlags = D3D11_BIND_SHADER_RESOURCE;

    D3D11_SUBRESOURCE_DATA subResource{};
    subResource.pSysMem = pendingRgba_.data();
    subResource.SysMemPitch = pendingW_ * 4;

    ID3D11Texture2D* tex = nullptr;
    if (SUCCEEDED(device_->CreateTexture2D(&desc, &subResource, &tex))) {
        D3D11_SHADER_RESOURCE_VIEW_DESC srvDesc{};
        srvDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
        srvDesc.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
        srvDesc.Texture2D.MipLevels = 1;

        device_->CreateShaderResourceView(tex, &srvDesc, &imageSrv_);
        tex->Release();
        imageWidth_ = pendingW_;
        imageHeight_ = pendingH_;
    }

    pendingRgba_.clear();
    pendingRgba_.shrink_to_fit();
    hasPendingTexture_.store(false);
}

void PreviewEngine::renderMarkdownFormatted(const std::string& md) {
    std::istringstream stream(md);
    std::string line;
    bool inCodeBlock = false;
    std::string codeBuffer;
    std::string codeLang;
    int blockId = 0;

    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();

        if (line.starts_with("```")) {
            if (!inCodeBlock) {
                inCodeBlock = true;
                codeLang = line.substr(3);
                codeBuffer.clear();
            } else {
                inCodeBlock = false;
                ImGui::PushID(blockId++);
                ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.07f, 0.08f, 0.10f, 1.0f));
                float height = std::min(260.0f, std::max(44.0f, (std::count(codeBuffer.begin(), codeBuffer.end(), '\n') + 2) * 20.0f));
                ImGui::BeginChild("MdCode", ImVec2(0, height), true, ImGuiWindowFlags_HorizontalScrollbar);
                if (!codeLang.empty()) {
                    ImGui::TextDisabled("[%s]", codeLang.c_str());
                    ImGui::SameLine();
                }
                if (ImGui::SmallButton("Копировать код")) {
                    fs_.copyToClipboard(codeBuffer);
                }
                ImGui::Separator();
                ImGui::TextColored(ImVec4(0.68f, 0.90f, 0.72f, 1.0f), "%s", codeBuffer.c_str());
                ImGui::EndChild();
                ImGui::PopStyleColor();
                ImGui::PopID();
            }
            continue;
        }

        if (inCodeBlock) {
            codeBuffer += line + "\n";
            continue;
        }

        if (line == "---" || line == "***" || line == "___") {
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();
            continue;
        }

        if (line.starts_with("### ")) {
            ImGui::Spacing();
            ImGui::TextColored(ImVec4(0.55f, 0.82f, 1.0f, 1.0f), "%s", stripInlineMarkdown(line.substr(4)).c_str());
            continue;
        }
        if (line.starts_with("## ")) {
            ImGui::Spacing();
            ImGui::SetWindowFontScale(1.15f);
            ImGui::TextColored(ImVec4(0.42f, 0.75f, 1.0f, 1.0f), "%s", stripInlineMarkdown(line.substr(3)).c_str());
            ImGui::SetWindowFontScale(1.0f);
            ImGui::Separator();
            continue;
        }
        if (line.starts_with("# ")) {
            ImGui::Spacing();
            ImGui::SetWindowFontScale(1.32f);
            ImGui::TextColored(ImVec4(0.96f, 0.80f, 0.38f, 1.0f), "%s", stripInlineMarkdown(line.substr(2)).c_str());
            ImGui::SetWindowFontScale(1.0f);
            ImGui::Separator();
            continue;
        }

        if (line.starts_with("> ")) {
            ImGui::TextColored(ImVec4(0.45f, 0.72f, 1.0f, 1.0f), "  |");
            ImGui::SameLine();
            ImGui::TextDisabled("%s", stripInlineMarkdown(line.substr(2)).c_str());
            continue;
        }

        if (line.starts_with("- ") || line.starts_with("* ")) {
            ImGui::Bullet();
            ImGui::TextWrapped("%s", stripInlineMarkdown(line.substr(2)).c_str());
            continue;
        }

        if (line.empty()) {
            ImGui::Spacing();
        } else {
            ImGui::TextWrapped("%s", stripInlineMarkdown(line).c_str());
        }
    }
}

void PreviewEngine::render() {
    std::lock_guard lock(dataMutex_);
    pollTailUpdate();

    ImGui::TextColored(ImVec4(0.45f, 0.72f, 1.0f, 1.0f), "БЫСТРЫЙ ПРЕДПРОСМОТР");
    ImGui::Separator();

    if (currentPath_.empty()) {
        ImGui::Spacing();
        ImGui::TextDisabled("Нажмите на любой файл слева,\nчтобы мгновенно открыть его содержимое.");
        return;
    }

    std::string fileNameUtf8 = FsEngine::wideToUtf8(currentPath_.filename().wstring());
    ImGui::TextWrapped("%s", fileNameUtf8.c_str());

    if (activeType_ == PreviewType::Text || activeType_ == PreviewType::Markdown) {
        ImGui::TextDisabled("Размер: %llu байт  |  Строк: %zu", fileSize_, lineCount_);
    } else {
        ImGui::TextDisabled("Размер: %llu байт", fileSize_);
    }

    if (ImGui::SmallButton("VS Code")) {
        fs_.openInVsCode(currentPath_);
    }
    ImGui::SameLine();
    if (sha256Cache_.empty()) {
        if (ImGui::SmallButton("SHA-256")) {
            sha256Cache_ = fs_.computeSha256(currentPath_);
        }
    } else {
        if (ImGui::SmallButton("Копировать SHA-256")) {
            fs_.copyToClipboard(sha256Cache_);
        }
    }

    if (activeType_ == PreviewType::Markdown) {
        ImGui::SameLine();
        if (ImGui::SmallButton(markdownRawMode_ ? "Оформленный MD" : "Исходник MD")) {
            markdownRawMode_ = !markdownRawMode_;
        }
    } else if (activeType_ == PreviewType::Text) {
        ImGui::SameLine();
        if (ImGui::SmallButton(showLineNumbers_ ? "Скрыть номера" : "Номера строк")) {
            showLineNumbers_ = !showLineNumbers_;
        }
        ImGui::SameLine();
        if (tailMode_) ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.22f, 0.62f, 0.35f, 1.0f));
        if (ImGui::SmallButton(tailMode_ ? "Tail: ВКЛ" : "Tail -f")) {
            tailMode_ = !tailMode_;
        }
        if (tailMode_) ImGui::PopStyleColor();
    }

    if (!sha256Cache_.empty()) {
        ImGui::TextColored(ImVec4(0.4f, 0.9f, 0.5f, 1.0f), "SHA-256: %s", sha256Cache_.c_str());
    }

    ImGui::Separator();

    if (loading_.load()) {
        ImGui::Text("Загрузка предпросмотра...");
        return;
    }

    if (activeType_ == PreviewType::Image && imageSrv_) {
        ImGui::Text("Разрешение: %d x %d px", imageWidth_, imageHeight_);
        ImGui::SameLine();
        if (ImGui::SmallButton("100%")) imageZoom_ = 1.0f;
        ImGui::SliderFloat("Масштаб", &imageZoom_, 0.1f, 5.0f, "%.2fx");

        ImGui::BeginChild("ImgScroll", ImVec2(0, 0), false, ImGuiWindowFlags_HorizontalScrollbar);
        ImVec2 avail = ImGui::GetContentRegionAvail();
        float scaleX = avail.x / static_cast<float>(imageWidth_);
        float scaleY = avail.y / static_cast<float>(imageHeight_);
        float fitScale = std::min(1.0f, std::min(scaleX, scaleY));
        if (fitScale <= 0.05f) fitScale = 0.25f;

        ImVec2 drawSize(imageWidth_ * fitScale * imageZoom_, imageHeight_ * fitScale * imageZoom_);
        ImGui::Image(reinterpret_cast<ImTextureID>(imageSrv_), drawSize);
        ImGui::EndChild();
    } else if (activeType_ == PreviewType::Archive) {
        ImGui::Text("Файлов в архиве: %zu", zipEntries_.size());
        if (ImGui::BeginTable("ZipTable", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY)) {
            ImGui::TableSetupColumn("Путь внутри архива");
            ImGui::TableSetupColumn("Сжатый", ImGuiTableColumnFlags_WidthFixed, 90.0f);
            ImGui::TableSetupColumn("Исходный", ImGuiTableColumnFlags_WidthFixed, 90.0f);
            ImGui::TableHeadersRow();

            for (const auto& entry : zipEntries_) {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::TextUnformatted(entry.filename.c_str());
                ImGui::TableSetColumnIndex(1);
                ImGui::Text("%u Б", entry.compressedSize);
                ImGui::TableSetColumnIndex(2);
                ImGui::Text("%u Б", entry.uncompressedSize);
            }
            ImGui::EndTable();
        }
    } else if (activeType_ == PreviewType::PEBinary) {
        if (!peInfo_.valid) {
            ImGui::TextColored(ImVec4(0.95f, 0.4f, 0.4f, 1.0f), "Некорректный или повреждённый PE-заголовок");
            return;
        }
        ImGui::Text("Архитектура: %s", peInfo_.architecture.c_str());
        ImGui::Text("Подсистема: %s", peInfo_.subsystem.c_str());
        ImGui::Text("Сборка: %s  |  Entry RVA: 0x%X", peInfo_.timestamp.c_str(), peInfo_.entryPointRva);
        ImGui::Separator();

        ImGui::BeginChild("PeDetails", ImVec2(0, 0), true);
        if (!peInfo_.sections.empty()) {
            if (ImGui::CollapsingHeader(std::format("Секции PE ({})", peInfo_.sections.size()).c_str(), ImGuiTreeNodeFlags_DefaultOpen)) {
                if (ImGui::BeginTable("PeSections", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg)) {
                    ImGui::TableSetupColumn("Имя");
                    ImGui::TableSetupColumn("RVA");
                    ImGui::TableSetupColumn("Raw Size");
                    ImGui::TableSetupColumn("Права");
                    ImGui::TableSetupColumn("Энтропия");
                    ImGui::TableHeadersRow();

                    for (const auto& s : peInfo_.sections) {
                        ImGui::TableNextRow();
                        ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(s.name.c_str());
                        ImGui::TableSetColumnIndex(1); ImGui::Text("0x%X", s.virtualAddress);
                        ImGui::TableSetColumnIndex(2); ImGui::Text("%u", s.rawSize);
                        ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(s.flags.c_str());
                        ImGui::TableSetColumnIndex(4);
                        if (s.entropy > 7.2) {
                            ImGui::TextColored(ImVec4(0.96f, 0.38f, 0.38f, 1.0f), "%.2f (упакован?)", s.entropy);
                        } else {
                            ImGui::Text("%.2f", s.entropy);
                        }
                    }
                    ImGui::EndTable();
                }
            }
        }
        if (ImGui::CollapsingHeader(std::format("Импортируемые DLL ({})", peInfo_.imports.size()).c_str(), ImGuiTreeNodeFlags_DefaultOpen)) {
            for (const auto& imp : peInfo_.imports) {
                if (imp.existsOnSystem) {
                    ImGui::TextColored(ImVec4(0.45f, 0.88f, 0.55f, 1.0f), "  [OK] %s", imp.dllName.c_str());
                } else {
                    ImGui::TextColored(ImVec4(0.96f, 0.35f, 0.35f, 1.0f), "  [НЕ НАЙДЕНА] %s", imp.dllName.c_str());
                }
            }
        }
        if (!peInfo_.exports.empty()) {
            if (ImGui::CollapsingHeader(std::format("Экспортируемые функции ({})", peInfo_.exports.size()).c_str())) {
                for (const auto& fn : peInfo_.exports) {
                    ImGui::TextDisabled("  %s", fn.c_str());
                }
            }
        }
        ImGui::EndChild();
    } else if (activeType_ == PreviewType::Markdown && !markdownRawMode_) {
        ImGui::BeginChild("MdRenderScroll", ImVec2(0, 0), true);
        renderMarkdownFormatted(textContent_);
        ImGui::EndChild();
    } else if (activeType_ == PreviewType::Text || (activeType_ == PreviewType::Markdown && markdownRawMode_)) {
        if (fileSize_ > 131072 && !tailMode_) {
            ImGui::TextColored(ImVec4(1.0f, 0.8f, 0.2f, 1.0f), "Показаны первые 128 КБ файла");
        }
        ImGui::BeginChild("TextScroll", ImVec2(0, 0), true, ImGuiWindowFlags_HorizontalScrollbar);
        if (!showLineNumbers_ && highlightLine_ <= 0) {
            ImGui::TextUnformatted(textContent_.c_str());
        } else {
            std::istringstream stream(textContent_);
            std::string line;
            int lineNum = 1;
            while (std::getline(stream, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                bool isTarget = (lineNum == highlightLine_);
                if (isTarget) {
                    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.85f, 0.25f, 1.0f));
                    if (scrollToHighlight_) {
                        ImGui::SetScrollHereY(0.35f);
                        scrollToHighlight_ = false;
                    }
                }
                if (showLineNumbers_) {
                    ImGui::TextDisabled("%4d |", lineNum);
                    ImGui::SameLine();
                }
                ImGui::TextUnformatted(line.c_str());
                if (isTarget) {
                    ImGui::PopStyleColor();
                }
                lineNum++;
            }
        }
        if (scrollToBottom_) {
            ImGui::SetScrollHereY(1.0f);
            scrollToBottom_ = false;
        }
        ImGui::EndChild();
    } else if (activeType_ == PreviewType::Hex) {
        ImGui::TextDisabled("Hex-инспектор (первые 4 КБ)");
        ImGui::BeginChild("HexScroll", ImVec2(0, 0), true);
        for (size_t offset = 0; offset < hexBytes_.size(); offset += 16) {
            std::string line = std::format("{:08X}  ", offset);
            std::string ascii;
            for (size_t i = 0; i < 16; ++i) {
                if (offset + i < hexBytes_.size()) {
                    uint8_t b = hexBytes_[offset + i];
                    line += std::format("{:02X} ", b);
                    ascii += (b >= 32 && b < 127) ? static_cast<char>(b) : '.';
                } else {
                    line += "   ";
                    ascii += ' ';
                }
            }
            line += " | " + ascii;
            ImGui::TextUnformatted(line.c_str());
        }
        ImGui::EndChild();
    }
}