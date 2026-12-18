#include "core/ntfs_recovery.hpp"
#include "core/fs_engine.hpp"
#include <windows.h>
#include <algorithm>
#include <cstring>
#include <format>
#include <fstream>

namespace {

template <typename T>
T readUnaligned(const uint8_t* ptr) {
    T val{};
    std::memcpy(&val, ptr, sizeof(T));
    return val;
}

std::wstring sanitizeFileName(const std::wstring& name) {
    std::wstring out = name;
    for (wchar_t& ch : out) {
        if (ch == L'<' || ch == L'>' || ch == L':' || ch == L'"' ||
            ch == L'/' || ch == L'\\' || ch == L'|' || ch == L'?' || ch == L'*') {
            ch = L'_';
        }
    }
    return out.empty() ? L"recovered_file" : out;
}

}

NtfsRecoveryEngine::~NtfsRecoveryEngine() {
    stopScan();
}

void NtfsRecoveryEngine::stopScan() {
    if (worker_.joinable()) {
        worker_.request_stop();
        worker_.join();
    }
    scanning_.store(false);
}

std::string NtfsRecoveryEngine::getLastStatus() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return lastStatus_;
}

std::vector<DeletedFileEntry> NtfsRecoveryEngine::getResults() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return results_;
}

bool NtfsRecoveryEngine::readVolumeParams(HANDLE hVol, VolumeParams& out) {
    std::vector<uint8_t> boot(512);
    DWORD bytesRead = 0;
    LARGE_INTEGER zero{};
    if (!SetFilePointerEx(hVol, zero, nullptr, FILE_BEGIN)) return false;
    if (!ReadFile(hVol, boot.data(), 512, &bytesRead, nullptr) || bytesRead != 512) return false;
    if (std::memcmp(boot.data() + 3, "NTFS    ", 8) != 0) return false;

    out.bytesPerSector = readUnaligned<uint16_t>(boot.data() + 0x0B);
    out.sectorsPerCluster = boot[0x0D];
    if (out.bytesPerSector == 0 || out.sectorsPerCluster == 0) return false;

    out.bytesPerCluster = out.bytesPerSector * out.sectorsPerCluster;
    uint64_t mftLcn = readUnaligned<uint64_t>(boot.data() + 0x30);
    out.mftStartOffset = mftLcn * out.bytesPerCluster;

    int8_t clustersPerRecord = static_cast<int8_t>(boot[0x40]);
    if (clustersPerRecord < 0) {
        out.recordSize = 1u << (-clustersPerRecord);
    } else {
        out.recordSize = static_cast<uint32_t>(clustersPerRecord) * out.bytesPerCluster;
    }

    return out.recordSize >= 512 && out.recordSize <= 4096;
}

bool NtfsRecoveryEngine::applyFixup(std::vector<uint8_t>& record, uint32_t bytesPerSector) {
    if (record.size() < 48 || bytesPerSector == 0) return false;
    uint16_t usaOffset = readUnaligned<uint16_t>(record.data() + 0x04);
    uint16_t usaCount = readUnaligned<uint16_t>(record.data() + 0x06);
    if (usaCount < 2 || usaOffset + usaCount * 2 > record.size()) return false;

    uint16_t usn = readUnaligned<uint16_t>(record.data() + usaOffset);
    for (uint16_t i = 1; i < usaCount; ++i) {
        size_t sectorEnd = static_cast<size_t>(i) * bytesPerSector - 2;
        if (sectorEnd + 2 > record.size()) return false;
        uint16_t diskVal = readUnaligned<uint16_t>(record.data() + sectorEnd);
        if (diskVal != usn) return false;
        uint16_t origVal = readUnaligned<uint16_t>(record.data() + usaOffset + i * 2);
        std::memcpy(record.data() + sectorEnd, &origVal, 2);
    }
    return true;
}

std::vector<DataRun> NtfsRecoveryEngine::parseDataRuns(const uint8_t* ptr, const uint8_t* end) {
    std::vector<DataRun> runs;
    int64_t currentLcn = 0;

    while (ptr < end && *ptr != 0x00) {
        uint8_t header = *ptr++;
        uint8_t lenSize = header & 0x0F;
        uint8_t offSize = (header >> 4) & 0x0F;
        if (lenSize == 0 || ptr + lenSize + offSize > end) break;

        uint64_t clusterLen = 0;
        for (uint8_t i = 0; i < lenSize; ++i) {
            clusterLen |= (static_cast<uint64_t>(ptr[i]) << (i * 8));
        }
        ptr += lenSize;

        if (offSize == 0) {
            runs.push_back({-1, clusterLen});
        } else {
            int64_t delta = 0;
            for (uint8_t i = 0; i < offSize; ++i) {
                delta |= (static_cast<int64_t>(ptr[i]) << (i * 8));
            }
            if (offSize < 8 && (ptr[offSize - 1] & 0x80)) {
                delta |= (~0LL << (offSize * 8));
            }
            ptr += offSize;
            currentLcn += delta;
            if (currentLcn >= 0 && clusterLen > 0) {
                runs.push_back({currentLcn, clusterLen});
            }
        }
    }
    return runs;
}

std::string NtfsRecoveryEngine::filetimeToString(uint64_t ft) {
    if (ft == 0) return {};
    FILETIME f{};
    f.dwLowDateTime = static_cast<DWORD>(ft & 0xFFFFFFFF);
    f.dwHighDateTime = static_cast<DWORD>(ft >> 32);
    SYSTEMTIME utc{}, loc{};
    if (!FileTimeToSystemTime(&f, &utc)) return {};
    if (!SystemTimeToTzSpecificLocalTime(nullptr, &utc, &loc)) return {};
    return std::format("{:02d}.{:02d}.{:04d} {:02d}:{:02d}", loc.wDay, loc.wMonth, loc.wYear, loc.wHour, loc.wMinute);
}

void NtfsRecoveryEngine::startScan(wchar_t driveLetter, const std::string& nameFilter, uint64_t maxRecords) {
    stopScan();

    {
        std::lock_guard<std::mutex> lock(mutex_);
        results_.clear();
        lastStatus_ = "Открытие тома...";
    }
    scannedRecords_.store(0);
    scanning_.store(true);

    std::wstring filterLower = FsEngine::toLowerWide(FsEngine::utf8ToWide(nameFilter));

    worker_ = std::jthread([this, driveLetter, filterLower, maxRecords](std::stop_token st) {
        std::wstring volPath = std::format(L"\\\\.\\{}:", driveLetter);
        HANDLE hVol = CreateFileW(
            volPath.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr
        );

        if (hVol == INVALID_HANDLE_VALUE) {
            DWORD err = GetLastError();
            std::lock_guard<std::mutex> lock(mutex_);
            lastStatus_ = (err == ERROR_ACCESS_DENIED)
                ? "Нет доступа. Запустите FastExplorer от имени администратора."
                : std::format("Не удалось открыть том {}: (код {})", static_cast<char>(driveLetter), err);
            scanning_.store(false);
            return;
        }

        VolumeParams vp{};
        if (!readVolumeParams(hVol, vp)) {
            CloseHandle(hVol);
            std::lock_guard<std::mutex> lock(mutex_);
            lastStatus_ = "Том не является NTFS или не удалось прочитать заголовок.";
            scanning_.store(false);
            return;
        }

        std::vector<uint8_t> mft0(vp.recordSize);
        LARGE_INTEGER pos{};
        pos.QuadPart = static_cast<LONGLONG>(vp.mftStartOffset);
        DWORD bytesRead = 0;
        if (!SetFilePointerEx(hVol, pos, nullptr, FILE_BEGIN) ||
            !ReadFile(hVol, mft0.data(), vp.recordSize, &bytesRead, nullptr) ||
            bytesRead != vp.recordSize ||
            std::memcmp(mft0.data(), "FILE", 4) != 0 ||
            !applyFixup(mft0, vp.bytesPerSector)) {
            CloseHandle(hVol);
            std::lock_guard<std::mutex> lock(mutex_);
            lastStatus_ = "Не удалось прочитать запись $MFT[0].";
            scanning_.store(false);
            return;
        }

        std::vector<DataRun> mftRuns;
        uint32_t attrOff = readUnaligned<uint16_t>(mft0.data() + 0x14);
        while (attrOff + 16 <= vp.recordSize) {
            uint32_t attrType = readUnaligned<uint32_t>(mft0.data() + attrOff);
            if (attrType == 0xFFFFFFFF) break;
            uint32_t attrLen = readUnaligned<uint32_t>(mft0.data() + attrOff + 0x04);
            if (attrLen == 0 || attrOff + attrLen > vp.recordSize) break;

            if (attrType == 0x80 && mft0[attrOff + 0x09] == 0 && mft0[attrOff + 0x08] == 1) {
                uint16_t runOff = readUnaligned<uint16_t>(mft0.data() + attrOff + 0x20);
                if (runOff < attrLen) {
                    mftRuns = parseDataRuns(mft0.data() + attrOff + runOff, mft0.data() + attrOff + attrLen);
                }
                break;
            }
            attrOff += attrLen;
        }

        if (mftRuns.empty()) {
            CloseHandle(hVol);
            std::lock_guard<std::mutex> lock(mutex_);
            lastStatus_ = "Не найдены фрагменты таблицы $MFT.";
            scanning_.store(false);
            return;
        }

        uint64_t mftIdx = 0;
        std::vector<uint8_t> recBuf(vp.recordSize);
        const uint32_t recordsPerCluster = vp.bytesPerCluster / vp.recordSize;
        if (recordsPerCluster == 0) {
            CloseHandle(hVol);
            scanning_.store(false);
            return;
        }

        size_t foundCount = 0;
        for (const auto& run : mftRuns) {
            if (st.stop_requested() || mftIdx >= maxRecords) break;
            if (run.lcn < 0) {
                mftIdx += run.clusterCount * recordsPerCluster;
                continue;
            }

            uint64_t totalRunBytes = run.clusterCount * vp.bytesPerCluster;
            uint64_t chunkSize = std::min<uint64_t>(totalRunBytes, 1024ULL * 1024ULL);
            chunkSize = (chunkSize / vp.recordSize) * vp.recordSize;
            if (chunkSize == 0) continue;

            std::vector<uint8_t> chunk(static_cast<size_t>(chunkSize));
            uint64_t runOffset = 0;

            while (runOffset < totalRunBytes && !st.stop_requested() && mftIdx < maxRecords) {
                uint64_t toRead = std::min<uint64_t>(chunkSize, totalRunBytes - runOffset);
                toRead = (toRead / vp.recordSize) * vp.recordSize;
                if (toRead == 0) break;

                LARGE_INTEGER readPos{};
                readPos.QuadPart = static_cast<LONGLONG>(static_cast<uint64_t>(run.lcn) * vp.bytesPerCluster + runOffset);
                if (!SetFilePointerEx(hVol, readPos, nullptr, FILE_BEGIN) ||
                    !ReadFile(hVol, chunk.data(), static_cast<DWORD>(toRead), &bytesRead, nullptr) ||
                    bytesRead == 0) {
                    break;
                }

                for (size_t off = 0; off + vp.recordSize <= bytesRead && mftIdx < maxRecords; off += vp.recordSize, ++mftIdx) {
                    if (st.stop_requested()) break;
                    scannedRecords_.store(mftIdx + 1);

                    if (std::memcmp(chunk.data() + off, "FILE", 4) != 0) continue;
                    std::memcpy(recBuf.data(), chunk.data() + off, vp.recordSize);

                    uint16_t flags = readUnaligned<uint16_t>(recBuf.data() + 0x16);
                    if ((flags & 0x01) != 0) continue;
                    if ((flags & 0x02) != 0) continue;
                    if (readUnaligned<uint64_t>(recBuf.data() + 0x20) != 0) continue;

                    if (!applyFixup(recBuf, vp.bytesPerSector)) continue;

                    std::wstring bestName;
                    uint8_t bestNs = 2;
                    uint64_t modTime = 0;
                    bool hasData = false;
                    bool isResident = false;
                    uint64_t fileSize = 0;
                    std::vector<uint8_t> residentData;
                    std::vector<DataRun> fileRuns;

                    uint32_t aOff = readUnaligned<uint16_t>(recBuf.data() + 0x14);
                    while (aOff + 16 <= vp.recordSize) {
                        uint32_t aType = readUnaligned<uint32_t>(recBuf.data() + aOff);
                        if (aType == 0xFFFFFFFF) break;
                        uint32_t aLen = readUnaligned<uint32_t>(recBuf.data() + aOff + 0x04);
                        if (aLen == 0 || aOff + aLen > vp.recordSize) break;

                        uint8_t nonRes = recBuf[aOff + 0x08];
                        uint8_t nameLen = recBuf[aOff + 0x09];

                        if (aType == 0x30 && nonRes == 0) {
                            uint32_t vLen = readUnaligned<uint32_t>(recBuf.data() + aOff + 0x10);
                            uint16_t vOff = readUnaligned<uint16_t>(recBuf.data() + aOff + 0x14);
                            if (vOff + 0x42 <= aLen && vLen >= 0x42) {
                                const uint8_t* fn = recBuf.data() + aOff + vOff;
                                uint8_t fnLen = fn[0x40];
                                uint8_t ns = fn[0x41];
                                if (fnLen > 0 && vOff + 0x42 + fnLen * 2 <= aLen) {
                                    if (bestName.empty() || (bestNs == 2 && ns != 2)) {
                                        bestName.assign(reinterpret_cast<const wchar_t*>(fn + 0x42), fnLen);
                                        bestNs = ns;
                                        modTime = readUnaligned<uint64_t>(fn + 0x10);
                                    }
                                }
                            }
                        } else if (aType == 0x80 && nameLen == 0 && !hasData) {
                            if (nonRes == 0) {
                                uint32_t vLen = readUnaligned<uint32_t>(recBuf.data() + aOff + 0x10);
                                uint16_t vOff = readUnaligned<uint16_t>(recBuf.data() + aOff + 0x14);
                                if (vOff + vLen <= aLen) {
                                    hasData = true;
                                    isResident = true;
                                    fileSize = vLen;
                                    residentData.assign(recBuf.data() + aOff + vOff, recBuf.data() + aOff + vOff + vLen);
                                }
                            } else if (aLen >= 0x40) {
                                uint16_t runOff = readUnaligned<uint16_t>(recBuf.data() + aOff + 0x20);
                                fileSize = readUnaligned<uint64_t>(recBuf.data() + aOff + 0x30);
                                if (runOff < aLen && fileSize > 0) {
                                    fileRuns = parseDataRuns(recBuf.data() + aOff + runOff, recBuf.data() + aOff + aLen);
                                    if (!fileRuns.empty()) {
                                        hasData = true;
                                        isResident = false;
                                    }
                                }
                            }
                        }

                        aOff += aLen;
                    }

                    if (bestName.empty() || !hasData || fileSize == 0) continue;
                    if (!filterLower.empty() && FsEngine::toLowerWide(bestName).find(filterLower) == std::wstring::npos) {
                        continue;
                    }

                    DeletedFileEntry entry;
                    entry.mftIndex = mftIdx;
                    entry.name = FsEngine::wideToUtf8(bestName);
                    entry.extension = FsEngine::wideToUtf8(fs::path(bestName).extension().wstring());
                    entry.size = fileSize;
                    entry.isResident = isResident;
                    entry.residentData = std::move(residentData);
                    entry.dataRuns = std::move(fileRuns);
                    entry.modifiedTime = filetimeToString(modTime);

                    {
                        std::lock_guard<std::mutex> lock(mutex_);
                        results_.push_back(std::move(entry));
                    }
                    ++foundCount;
                }

                runOffset += bytesRead;
            }
        }

        CloseHandle(hVol);
        {
            std::lock_guard<std::mutex> lock(mutex_);
            lastStatus_ = std::format("Готово. Проверено записей $MFT: {}, найдено удалённых файлов: {}",
                                      scannedRecords_.load(), foundCount);
        }
        scanning_.store(false);
    });
}

bool NtfsRecoveryEngine::recoverFiles(
    wchar_t driveLetter,
    const std::vector<DeletedFileEntry>& files,
    const fs::path& outputDir,
    std::string& outLog
) {
    if (files.empty()) {
        outLog = "Не выбраны файлы для восстановления.";
        return false;
    }

    std::error_code ec;
    fs::create_directories(outputDir, ec);
    if (ec) {
        outLog = "Не удалось создать папку для восстановления.";
        return false;
    }

    std::wstring volPath = std::format(L"\\\\.\\{}:", driveLetter);
    HANDLE hVol = CreateFileW(
        volPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );

    if (hVol == INVALID_HANDLE_VALUE) {
        outLog = "Нет доступа к тому. Запустите FastExplorer от имени администратора.";
        return false;
    }

    VolumeParams vp{};
    if (!readVolumeParams(hVol, vp)) {
        CloseHandle(hVol);
        outLog = "Ошибка чтения параметров NTFS.";
        return false;
    }

    int okCount = 0;
    int failCount = 0;
    std::vector<uint8_t> clusterBuf(vp.bytesPerCluster);

    for (const auto& f : files) {
        std::wstring safeName = sanitizeFileName(FsEngine::utf8ToWide(f.name));
        fs::path dest = outputDir / safeName;
        if (fs::exists(dest, ec)) {
            dest = outputDir / (std::format(L"{}_{}", f.mftIndex, safeName));
        }

        std::ofstream out(dest, std::ios::binary);
        if (!out) {
            ++failCount;
            continue;
        }

        if (f.isResident) {
            out.write(reinterpret_cast<const char*>(f.residentData.data()), static_cast<std::streamsize>(f.residentData.size()));
            ++okCount;
            continue;
        }

        uint64_t remaining = f.size;
        bool writeOk = true;
        for (const auto& run : f.dataRuns) {
            if (remaining == 0) break;
            if (run.lcn < 0) {
                std::vector<uint8_t> zeros(vp.bytesPerCluster, 0);
                for (uint64_t c = 0; c < run.clusterCount && remaining > 0; ++c) {
                    uint64_t toWrite = std::min<uint64_t>(remaining, vp.bytesPerCluster);
                    out.write(reinterpret_cast<const char*>(zeros.data()), static_cast<std::streamsize>(toWrite));
                    remaining -= toWrite;
                }
                continue;
            }

            for (uint64_t c = 0; c < run.clusterCount && remaining > 0; ++c) {
                LARGE_INTEGER pos{};
                pos.QuadPart = static_cast<LONGLONG>((static_cast<uint64_t>(run.lcn) + c) * vp.bytesPerCluster);
                DWORD readBytes = 0;
                if (!SetFilePointerEx(hVol, pos, nullptr, FILE_BEGIN) ||
                    !ReadFile(hVol, clusterBuf.data(), vp.bytesPerCluster, &readBytes, nullptr) ||
                    readBytes == 0) {
                    writeOk = false;
                    break;
                }
                uint64_t toWrite = std::min<uint64_t>(remaining, readBytes);
                out.write(reinterpret_cast<const char*>(clusterBuf.data()), static_cast<std::streamsize>(toWrite));
                remaining -= toWrite;
            }
            if (!writeOk) break;
        }

        out.close();
        if (writeOk) ++okCount;
        else ++failCount;
    }

    CloseHandle(hVol);
    outLog = std::format("Восстановлено файлов: {}, ошибок: {}", okCount, failCount);
    return okCount > 0 && failCount == 0;
}