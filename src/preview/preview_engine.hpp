#pragma once

#include "core/fs_engine.hpp"
#include <d3d11.h>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

enum class PreviewType {
    None,
    Text,
    Markdown,
    Image,
    Archive,
    PEBinary,
    Hex
};

struct ZipEntryInfo {
    std::string filename;
    uint32_t compressedSize = 0;
    uint32_t uncompressedSize = 0;
};

struct PeImportInfo {
    std::string dllName;
    bool existsOnSystem = true;
};

struct PeSectionInfo {
    std::string name;
    uint32_t virtualAddress = 0;
    uint32_t virtualSize = 0;
    uint32_t rawSize = 0;
    std::string flags;
    double entropy = 0.0;
};

struct PeMetadata {
    bool valid = false;
    std::string architecture;
    std::string subsystem;
    std::string timestamp;
    uint32_t entryPointRva = 0;
    std::vector<PeSectionInfo> sections;
    std::vector<PeImportInfo> imports;
    std::vector<std::string> exports;
};

class PreviewEngine {
public:
    PreviewEngine(ID3D11Device* device, FsEngine& fsEngine);
    ~PreviewEngine();

    void requestPreview(const fs::path& path, int targetLine = 0);
    void updateGpuResources();
    void render();
    void clear();

private:
    void releaseTexture();
    void renderMarkdownFormatted(const std::string& md);
    void pollTailUpdate();

    ID3D11Device* device_ = nullptr;
    FsEngine& fs_;
    ID3D11ShaderResourceView* imageSrv_ = nullptr;
    int imageWidth_ = 0;
    int imageHeight_ = 0;
    float imageZoom_ = 1.0f;

    std::jthread worker_;
    std::mutex dataMutex_;

    fs::path currentPath_;
    PreviewType activeType_ = PreviewType::None;
    uint64_t fileSize_ = 0;
    size_t lineCount_ = 0;
    std::string sha256Cache_;
    bool markdownRawMode_ = false;
    bool showLineNumbers_ = true;

    int highlightLine_ = 0;
    bool scrollToHighlight_ = false;

    bool tailMode_ = false;
    bool scrollToBottom_ = false;
    std::chrono::steady_clock::time_point lastTailPoll_{};

    std::string textContent_;
    std::vector<uint8_t> hexBytes_;
    std::vector<ZipEntryInfo> zipEntries_;
    PeMetadata peInfo_;

    std::vector<uint8_t> pendingRgba_;
    int pendingW_ = 0;
    int pendingH_ = 0;
    std::atomic<bool> hasPendingTexture_{false};
    std::atomic<bool> loading_{false};
};