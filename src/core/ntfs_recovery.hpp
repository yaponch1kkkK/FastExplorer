#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

struct DataRun {
    int64_t lcn = -1;
    uint64_t clusterCount = 0;
};

struct DeletedFileEntry {
    uint64_t mftIndex = 0;
    std::string name;
    std::string extension;
    uint64_t size = 0;
    bool isResident = false;
    std::vector<uint8_t> residentData;
    std::vector<DataRun> dataRuns;
    std::string modifiedTime;
    bool selected = false;
};

class NtfsRecoveryEngine {
public:
    NtfsRecoveryEngine() = default;
    ~NtfsRecoveryEngine();

    void startScan(wchar_t driveLetter, const std::string& nameFilter = "", uint64_t maxRecords = 250000);
    void stopScan();

    bool isScanning() const { return scanning_.load(); }
    uint64_t getScannedRecords() const { return scannedRecords_.load(); }
    std::string getLastStatus() const;
    std::vector<DeletedFileEntry> getResults() const;

    bool recoverFiles(
        wchar_t driveLetter,
        const std::vector<DeletedFileEntry>& files,
        const fs::path& outputDir,
        std::string& outLog
    );

private:
    struct VolumeParams {
        uint32_t bytesPerSector = 512;
        uint32_t sectorsPerCluster = 8;
        uint32_t bytesPerCluster = 4096;
        uint32_t recordSize = 1024;
        uint64_t mftStartOffset = 0;
    };

    bool readVolumeParams(HANDLE hVol, VolumeParams& out);
    bool applyFixup(std::vector<uint8_t>& record, uint32_t bytesPerSector);
    std::vector<DataRun> parseDataRuns(const uint8_t* ptr, const uint8_t* end);
    std::string filetimeToString(uint64_t ft);

    std::jthread worker_;
    std::atomic<bool> scanning_{false};
    std::atomic<uint64_t> scannedRecords_{0};

    mutable std::mutex mutex_;
    std::vector<DeletedFileEntry> results_;
    std::string lastStatus_;
};