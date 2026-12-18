#include "core/fs_engine.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <shellapi.h>

#include <algorithm>
#include <chrono>
#include <format>
#include <fstream>
#include <queue>
#include <sstream>
#include <unordered_set>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "shell32.lib")

namespace {

std::string formatFileTime(const FILETIME& ft) {
    FILETIME localFt{};
    SYSTEMTIME st{};
    if (!FileTimeToLocalFileTime(&ft, &localFt) || !FileTimeToSystemTime(&localFt, &st)) {
        return "";
    }
    return std::format("{:02d}.{:02d}.{:04d} {:02d}:{:02d}",
                       st.wDay, st.wMonth, st.wYear, st.wHour, st.wMinute);
}

uint64_t computeFolderSizeSync(const fs::path& dir, std::stop_token st = {}) {
    uint64_t total = 0;
    std::error_code ec;
    auto opts = fs::directory_options::skip_permission_denied;
    for (fs::recursive_directory_iterator it(dir, opts, ec), end; it != end && !ec; it.increment(ec)) {
        if (st.stop_requested()) break;
        if (it->is_regular_file(ec)) {
            total += it->file_size(ec);
        }
    }
    return total;
}

std::string runProcessCapture(const std::wstring& cmdLine, const fs::path& workDir, DWORD timeoutMs = 30000, DWORD* outExitCode = nullptr) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE hRead = nullptr, hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return "";
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;

    PROCESS_INFORMATION pi{};
    std::wstring mutableCmd = cmdLine;
    std::string output;
    if (CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr,
                       workDir.empty() ? nullptr : workDir.c_str(), &si, &pi)) {
        CloseHandle(hWrite);
        hWrite = nullptr;

        char buf[512];
        DWORD bytesRead = 0;
        while (ReadFile(hRead, buf, sizeof(buf) - 1, &bytesRead, nullptr) && bytesRead > 0) {
            buf[bytesRead] = '\0';
            output += buf;
        }
        WaitForSingleObject(pi.hProcess, timeoutMs);
        if (outExitCode) {
            GetExitCodeProcess(pi.hProcess, outExitCode);
        }
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    if (hWrite) CloseHandle(hWrite);
    CloseHandle(hRead);
    return output;
}

DWORD runWinRarWait(const std::wstring& cmdLine, const fs::path& workDir, DWORD timeoutMs = 120000, DWORD* outLastError = nullptr) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> mutableCmd(cmdLine.begin(), cmdLine.end());
    mutableCmd.push_back(L'\0');

    if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE, 0, nullptr,
                        workDir.empty() ? nullptr : workDir.c_str(), &si, &pi)) {
        if (outLastError) *outLastError = GetLastError();
        return static_cast<DWORD>(-1);
    }

    WaitForSingleObject(pi.hProcess, timeoutMs);
    DWORD exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return exitCode;
}

std::wstring escapeWinRarArg(const std::wstring& input) {
    std::wstring out;
    out.reserve(input.size() + 8);
    for (wchar_t ch : input) {
        if (ch == L'"') out += L"\\\"";
        else out.push_back(ch);
    }
    return out;
}

std::string oemToUtf8(const std::string& oem) {
    if (oem.empty()) return {};
    int wlen = MultiByteToWideChar(CP_OEMCP, 0, oem.c_str(), static_cast<int>(oem.size()), nullptr, 0);
    if (wlen <= 0) return oem;
    std::wstring w(wlen, L'\0');
    MultiByteToWideChar(CP_OEMCP, 0, oem.c_str(), static_cast<int>(oem.size()), w.data(), wlen);
    return FsEngine::wideToUtf8(w);
}

std::string runGitCommand(const fs::path& workDir, const std::wstring& args, DWORD timeoutMs = 15000, DWORD* outExitCode = nullptr) {
    return runProcessCapture(L"git.exe " + args, workDir, timeoutMs, outExitCode);
}

std::string escapeGitArg(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (char c : input) {
        if (c == '\\' || c == '"') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

}

FsEngine::~FsEngine() {
    if (folderSizeWorker_.joinable()) {
        folderSizeWorker_.request_stop();
        folderSizeWorker_.join();
    }
    stopDeepSearch();
}

std::wstring FsEngine::utf8ToWide(const std::string& utf8) {
    if (utf8.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(needed, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), static_cast<int>(utf8.size()), out.data(), needed);
    return out;
}

std::string FsEngine::wideToUtf8(const std::wstring& wide) {
    if (wide.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(needed, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring FsEngine::toLowerWide(const std::wstring& input) {
    if (input.empty()) return {};
    std::wstring out = input;
    CharLowerBuffW(out.data(), static_cast<DWORD>(out.size()));
    return out;
}

std::string FsEngine::computeSha256(const fs::path& filePath) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return {};

    DWORD hashObjSize = 0, dataSize = 0, hashSize = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&hashObjSize), sizeof(DWORD), &dataSize, 0);
    BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashSize), sizeof(DWORD), &dataSize, 0);

    std::vector<BYTE> hashObj(hashObjSize);
    std::vector<BYTE> hashVal(hashSize);

    if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), hashObjSize, nullptr, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return {};
    }

    std::ifstream in(filePath, std::ios::binary);
    if (!in) {
        BCryptDestroyHash(hHash);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return {};
    }

    std::vector<char> buf(64 * 1024);
    while (in.read(buf.data(), buf.size()) || in.gcount() > 0) {
        BCryptHashData(hHash, reinterpret_cast<PUCHAR>(buf.data()), static_cast<ULONG>(in.gcount()), 0);
    }

    BCryptFinishHash(hHash, hashVal.data(), hashSize, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    std::string hex;
    hex.reserve(hashSize * 2);
    for (BYTE b : hashVal) {
        hex += std::format("{:02x}", b);
    }
    return hex;
}

std::vector<DriveInfo> FsEngine::getDrives() {
    std::vector<DriveInfo> result;
    DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if ((mask & (1u << i)) == 0) continue;
        wchar_t root[4] = {static_cast<wchar_t>(L'A' + i), L':', L'\\', L'\0'};
        DriveInfo info;
        info.letter = std::format("{}:", static_cast<char>('A' + i));
        info.rootPath = root;

        wchar_t volName[MAX_PATH]{};
        if (GetVolumeInformationW(root, volName, MAX_PATH, nullptr, nullptr, nullptr, nullptr, 0)) {
            info.label = wideToUtf8(volName);
        }

        ULARGE_INTEGER freeBytes{}, totalBytes{};
        if (GetDiskFreeSpaceExW(root, &freeBytes, &totalBytes, nullptr)) {
            info.freeBytes = freeBytes.QuadPart;
            info.totalBytes = totalBytes.QuadPart;
        }
        result.push_back(std::move(info));
    }
    return result;
}

std::vector<FileEntry> FsEngine::listDirectory(const fs::path& dir, bool showHidden) {
    std::vector<FileEntry> entries;
    std::wstring pattern = dir.wstring();
    if (!pattern.empty() && pattern.back() != L'\\') pattern += L'\\';
    pattern += L'*';

    WIN32_FIND_DATAW ffd{};
    HANDLE hFind = FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &ffd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
    if (hFind == INVALID_HANDLE_VALUE) return entries;

    do {
        if (wcscmp(ffd.cFileName, L".") == 0 || wcscmp(ffd.cFileName, L"..") == 0) continue;

        bool isHidden = (ffd.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN) != 0 ||
                        (ffd.dwFileAttributes & FILE_ATTRIBUTE_SYSTEM) != 0;
        if (!showHidden && isHidden) continue;

        bool isDir = (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        FileEntry entry;
        entry.isDirectory = isDir;
        entry.isHidden = isHidden;
        entry.fullPath = dir / ffd.cFileName;
        entry.name = wideToUtf8(ffd.cFileName);
        entry.nameLowerW = toLowerWide(ffd.cFileName);
        entry.lastWriteTime = formatFileTime(ffd.ftLastWriteTime);

        if (isDir) {
            entry.stem = entry.name;
            entry.extension.clear();
            bool ready = false;
            uint64_t cached = getCachedFolderSize(entry.fullPath, ready);
            if (ready) {
                entry.size = cached;
                entry.sizeCalculated = true;
            }
        } else {
            entry.stem = wideToUtf8(entry.fullPath.stem().wstring());
            entry.extension = wideToUtf8(entry.fullPath.extension().wstring());
            entry.size = (static_cast<uint64_t>(ffd.nFileSizeHigh) << 32) | ffd.nFileSizeLow;
            entry.sizeCalculated = true;
        }

        entries.push_back(std::move(entry));
    } while (FindNextFileW(hFind, &ffd));

    FindClose(hFind);

    std::sort(entries.begin(), entries.end(), [](const FileEntry& a, const FileEntry& b) {
        if (a.isDirectory != b.isDirectory) return a.isDirectory > b.isDirectory;
        return a.nameLowerW < b.nameLowerW;
    });

    return entries;
}

GitState FsEngine::queryGitState(const fs::path& dir) {
    GitState state;
    std::error_code ec;
    if (!fs::exists(dir, ec)) return state;

    fs::path current = dir;
    fs::path repoRoot;
    while (!current.empty()) {
        if (fs::exists(current / L".git", ec)) {
            repoRoot = current;
            break;
        }
        fs::path parent = current.parent_path();
        if (parent == current) break;
        current = parent;
    }

    if (repoRoot.empty()) return state;
    state.isRepo = true;
    state.repoRoot = repoRoot;

    std::string headOut = runGitCommand(repoRoot, L"rev-parse --abbrev-ref HEAD", 2000);
    if (!headOut.empty()) {
        while (!headOut.empty() && (headOut.back() == '\n' || headOut.back() == '\r')) headOut.pop_back();
        state.branch = headOut;
    } else {
        state.branch = "HEAD (detached)";
    }

    std::string branchesOut = runGitCommand(repoRoot, L"branch --no-color", 2000);
    std::stringstream ss(branchesOut);
    std::string bLine;
    while (std::getline(ss, bLine)) {
        if (bLine.empty()) continue;
        if (bLine.back() == '\r') bLine.pop_back();
        if (bLine.starts_with("* ")) bLine = bLine.substr(2);
        else if (bLine.starts_with("  ")) bLine = bLine.substr(2);

        size_t first = bLine.find_first_not_of(" \t");
        if (first != std::string::npos) bLine = bLine.substr(first);
        if (!bLine.empty()) {
            state.allBranches.push_back(bLine);
        }
    }

    std::string statusOut = runGitCommand(repoRoot, L"status --porcelain", 2000);
    std::stringstream ssStat(statusOut);
    std::string line;
    while (std::getline(ssStat, line)) {
        if (line.size() < 4) continue;
        std::string badge = line.substr(0, 2);
        std::string relFileStr = line.substr(3);
        if (badge == "M " || badge == " M") badge = "M";
        else if (badge == "??") badge = "?";
        else if (badge == "A " || badge == " A") badge = "A";
        else if (badge == "D " || badge == " D") badge = "D";
        else badge = badge.substr(0, 1);

        fs::path fullFile = repoRoot / utf8ToWide(relFileStr);
        state.fileStatuses[toLowerWide(fullFile.lexically_normal().wstring())] = badge;
    }

    return state;
}

bool FsEngine::switchGitBranch(const fs::path& repoDir, const std::string& branchName, std::string* outLog) {
    DWORD exitCode = 1;
    std::string out = runGitCommand(repoDir, L"checkout \"" + utf8ToWide(escapeGitArg(branchName)) + L"\"", 5000, &exitCode);
    if (outLog) *outLog = out;
    return exitCode == 0;
}

std::string FsEngine::gitGetStatusShort(const fs::path& repoDir) {
    return runGitCommand(repoDir, L"status --short", 3000);
}

bool FsEngine::gitStageAll(const fs::path& repoDir, std::string& outLog) {
    DWORD exitCode = 1;
    outLog = runGitCommand(repoDir, L"add -A", 10000, &exitCode);
    if (exitCode == 0 && outLog.empty()) outLog = "Все изменения добавлены в индекс (git add -A).";
    return exitCode == 0;
}

bool FsEngine::gitCommit(const fs::path& repoDir, const std::string& message, std::string& outLog) {
    if (message.empty()) {
        outLog = "Введите текст коммита.";
        return false;
    }
    DWORD exitCode = 1;
    std::string escaped = escapeGitArg(message);
    outLog = runGitCommand(repoDir, L"commit -m \"" + utf8ToWide(escaped) + L"\"", 15000, &exitCode);
    return exitCode == 0;
}

bool FsEngine::gitPush(const fs::path& repoDir, std::string& outLog) {
    DWORD exitCode = 1;
    outLog = runGitCommand(repoDir, L"push", 30000, &exitCode);
    if (exitCode == 0 && outLog.empty()) outLog = "Push выполнен успешно.";
    return exitCode == 0;
}

bool FsEngine::gitPull(const fs::path& repoDir, std::string& outLog) {
    DWORD exitCode = 1;
    outLog = runGitCommand(repoDir, L"pull", 30000, &exitCode);
    if (exitCode == 0 && outLog.empty()) outLog = "Pull выполнен успешно.";
    return exitCode == 0;
}

std::string FsEngine::gitGetDiff(const fs::path& repoDir, const fs::path& filePath) {
    std::wstring args = L"diff --no-color";
    if (!filePath.empty()) {
        std::error_code ec;
        fs::path rel = fs::relative(filePath, repoDir, ec);
        args += L" -- \"" + (ec ? filePath.wstring() : rel.wstring()) + L"\"";
    }
    return runGitCommand(repoDir, args, 8000);
}

std::vector<GitCommitEntry> FsEngine::gitGetLog(const fs::path& repoDir, int count) {
    std::vector<GitCommitEntry> entries;
    std::wstring args = L"log -n " + std::to_wstring(count) + L" --pretty=format:%h|%an|%ad|%s --date=short";
    std::string out = runGitCommand(repoDir, args, 5000);
    std::stringstream ss(out);
    std::string line;
    while (std::getline(ss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t p1 = line.find('|');
        size_t p2 = (p1 == std::string::npos) ? std::string::npos : line.find('|', p1 + 1);
        size_t p3 = (p2 == std::string::npos) ? std::string::npos : line.find('|', p2 + 1);
        if (p1 == std::string::npos || p2 == std::string::npos || p3 == std::string::npos) continue;
        entries.push_back({
            line.substr(0, p1),
            line.substr(p1 + 1, p2 - p1 - 1),
            line.substr(p2 + 1, p3 - p2 - 1),
            line.substr(p3 + 1)
        });
    }
    return entries;
}

bool FsEngine::gitStageFile(const fs::path& repoDir, const fs::path& filePath, std::string& outLog) {
    DWORD exitCode = 1;
    std::error_code ec;
    fs::path rel = fs::relative(filePath, repoDir, ec);
    outLog = runGitCommand(repoDir, L"add -- \"" + (ec ? filePath.wstring() : rel.wstring()) + L"\"", 5000, &exitCode);
    return exitCode == 0;
}

bool FsEngine::gitUnstageFile(const fs::path& repoDir, const fs::path& filePath, std::string& outLog) {
    DWORD exitCode = 1;
    std::error_code ec;
    fs::path rel = fs::relative(filePath, repoDir, ec);
    outLog = runGitCommand(repoDir, L"restore --staged -- \"" + (ec ? filePath.wstring() : rel.wstring()) + L"\"", 5000, &exitCode);
    return exitCode == 0;
}

bool FsEngine::gitDiscardFile(const fs::path& repoDir, const fs::path& filePath, std::string& outLog) {
    DWORD exitCode = 1;
    std::error_code ec;
    fs::path rel = fs::relative(filePath, repoDir, ec);
    outLog = runGitCommand(repoDir, L"checkout -- \"" + (ec ? filePath.wstring() : rel.wstring()) + L"\"", 5000, &exitCode);
    return exitCode == 0;
}

std::vector<FileAclEntry> FsEngine::getFilePermissions(const fs::path& target) {
    std::vector<FileAclEntry> result;
    std::wstring cmd = L"icacls.exe \"" + target.wstring() + L"\"";
    std::string raw = oemToUtf8(runProcessCapture(cmd, {}, 8000));
    std::string targetUtf8 = wideToUtf8(target.wstring());

    std::stringstream ss(raw);
    std::string line;
    while (std::getline(ss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        if (line.find("Successfully processed") != std::string::npos ||
            line.find("Успешно обработано") != std::string::npos) break;

        if (line.starts_with(targetUtf8)) {
            line = line.substr(targetUtf8.size());
        }
        size_t first = line.find_first_not_of(" \t");
        if (first == std::string::npos) continue;
        line = line.substr(first);

        size_t colon = line.rfind(':');
        if (colon == std::string::npos || colon == 0) continue;

        FileAclEntry entry;
        entry.account = line.substr(0, colon);
        entry.rights = line.substr(colon + 1);
        entry.inherited = (entry.rights.find("(I)") != std::string::npos);
        result.push_back(std::move(entry));
    }
    return result;
}

bool FsEngine::grantFilePermission(const fs::path& target, const std::string& account, const std::string& rights, bool recursive, std::string& outLog) {
    if (account.empty() || rights.empty()) {
        outLog = "Укажите пользователя/группу и права.";
        return false;
    }
    DWORD code = 1;
    std::wstring cmd = L"icacls.exe \"" + target.wstring() + L"\" /grant \"" + utf8ToWide(account) + L"\":(" + utf8ToWide(rights) + L")";
    if (recursive) cmd += L" /T";
    outLog = oemToUtf8(runProcessCapture(cmd, {}, 15000, &code));
    return code == 0;
}

bool FsEngine::denyFilePermission(const fs::path& target, const std::string& account, const std::string& rights, bool recursive, std::string& outLog) {
    if (account.empty() || rights.empty()) {
        outLog = "Укажите пользователя/группу и права.";
        return false;
    }
    DWORD code = 1;
    std::wstring cmd = L"icacls.exe \"" + target.wstring() + L"\" /deny \"" + utf8ToWide(account) + L"\":(" + utf8ToWide(rights) + L")";
    if (recursive) cmd += L" /T";
    outLog = oemToUtf8(runProcessCapture(cmd, {}, 15000, &code));
    return code == 0;
}

bool FsEngine::removeFilePermission(const fs::path& target, const std::string& account, bool recursive, std::string& outLog) {
    if (account.empty()) return false;
    DWORD code = 1;
    std::wstring cmd = L"icacls.exe \"" + target.wstring() + L"\" /remove \"" + utf8ToWide(account) + L"\"";
    if (recursive) cmd += L" /T";
    outLog = oemToUtf8(runProcessCapture(cmd, {}, 15000, &code));
    return code == 0;
}

bool FsEngine::setPermissionsInheritance(const fs::path& target, bool enable, bool recursive, std::string& outLog) {
    DWORD code = 1;
    std::wstring cmd = L"icacls.exe \"" + target.wstring() + (enable ? L"\" /inheritance:e" : L"\" /inheritance:d");
    if (recursive) cmd += L" /T";
    outLog = oemToUtf8(runProcessCapture(cmd, {}, 15000, &code));
    return code == 0;
}

bool FsEngine::resetFilePermissions(const fs::path& target, bool recursive, std::string& outLog) {
    DWORD code = 1;
    std::wstring cmd = L"icacls.exe \"" + target.wstring() + L"\" /reset";
    if (recursive) cmd += L" /T";
    outLog = oemToUtf8(runProcessCapture(cmd, {}, 15000, &code));
    return code == 0;
}

std::wstring FsEngine::findWinRarExe(bool consoleRar) {
    const wchar_t* exeName = consoleRar ? L"Rar.exe" : L"WinRAR.exe";
    const wchar_t* candidates[] = {
        L"C:\\Program Files\\WinRAR\\",
        L"C:\\Program Files (x86)\\WinRAR\\"
    };
    std::error_code ec;
    for (const wchar_t* dir : candidates) {
        fs::path full = fs::path(dir) / exeName;
        if (fs::exists(full, ec)) return full.wstring();
    }
    wchar_t found[MAX_PATH]{};
    if (SearchPathW(nullptr, exeName, nullptr, MAX_PATH, found, nullptr) > 0) {
        return found;
    }
    return {};
}

bool FsEngine::winRarCompress(const std::vector<fs::path>& items, const fs::path& archivePath, const WinRarOptions& opts, std::string& outLog) {
    std::wstring exe = findWinRarExe(false);
    if (exe.empty()) {
        outLog = "WinRAR не найден в системе (C:\\Program Files\\WinRAR\\WinRAR.exe).";
        return false;
    }
    if (items.empty()) {
        outLog = "Не выбраны файлы для архивации.";
        return false;
    }

    std::wstring cmd = L"\"" + exe + L"\" a -ibck -y -ep1 -m" + std::to_wstring(std::clamp(opts.compressionLevel, 0, 5));
    if (opts.format == "zip") cmd += L" -afzip";
    else cmd += L" -afrar";
    if (opts.deleteSourceAfter) cmd += L" -df";
    if (!opts.password.empty()) {
        std::wstring passEsc = escapeWinRarArg(utf8ToWide(opts.password));
        cmd += (opts.format == "rar") ? (L" -hp\"" + passEsc + L"\"") : (L" -p\"" + passEsc + L"\"");
    }

    cmd += L" \"" + archivePath.wstring() + L"\"";
    for (const auto& item : items) {
        cmd += L" \"" + item.wstring() + L"\"";
    }

    DWORD lastErr = 0;
    DWORD code = runWinRarWait(cmd, archivePath.parent_path(), 120000, &lastErr);
    if (code == static_cast<DWORD>(-1)) {
        outLog = std::format("Ошибка запуска WinRAR (код {}).", lastErr);
        return false;
    }
    if (code == 0) {
        outLog = opts.password.empty()
            ? "Архив успешно создан."
            : "Архив с паролем успешно создан.";
        return true;
    }
    outLog = std::format("WinRAR завершился с кодом ошибки {}.", code);
    return false;
}

bool FsEngine::winRarExtract(const fs::path& archivePath, const fs::path& destDir, const std::string& password, std::string& outLog) {
    std::wstring exe = findWinRarExe(false);
    if (exe.empty()) {
        outLog = "WinRAR не найден в системе.";
        return false;
    }
    std::error_code ec;
    fs::create_directories(destDir, ec);

    std::wstring cmd = L"\"" + exe + L"\" x -ibck -y";
    if (!password.empty()) {
        std::wstring passEsc = escapeWinRarArg(utf8ToWide(password));
        cmd += L" -p\"" + passEsc + L"\"";
    } else {
        cmd += L" -p-";
    }
    std::wstring destW = destDir.wstring();
    if (!destW.empty() && destW.back() != L'\\') destW.push_back(L'\\');
    cmd += L" \"" + archivePath.wstring() + L"\" \"" + destW + L"\"";

    DWORD lastErr = 0;
    DWORD code = runWinRarWait(cmd, destDir, 120000, &lastErr);
    if (code == static_cast<DWORD>(-1)) {
        outLog = std::format("Ошибка запуска WinRAR (код {}).", lastErr);
        return false;
    }
    if (code == 0) {
        outLog = "Архив успешно распакован.";
        return true;
    }
    outLog = std::format("Ошибка распаковки (код {}). Возможно, неверный пароль.", code);
    return false;
}

bool FsEngine::winRarOpen(const fs::path& archivePath) {
    std::wstring exe = findWinRarExe(false);
    if (!exe.empty()) {
        std::wstring args = L"\"" + archivePath.wstring() + L"\"";
        HINSTANCE res = ShellExecuteW(nullptr, L"open", exe.c_str(), args.c_str(), nullptr, SW_SHOWNORMAL);
        if (reinterpret_cast<INT_PTR>(res) > 32) {
            return true;
        }
    }
    HINSTANCE fallback = ShellExecuteW(nullptr, L"open", archivePath.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<INT_PTR>(fallback) > 32;
}

void FsEngine::requestFolderSizesAsync(const fs::path& dir) {
    if (folderSizeWorker_.joinable()) {
        folderSizeWorker_.request_stop();
        folderSizeWorker_.join();
    }

    folderSizeWorker_ = std::jthread([this, dir](std::stop_token st) {
        std::error_code ec;
        for (const auto& entry : fs::directory_iterator(dir, fs::directory_options::skip_permission_denied, ec)) {
            if (st.stop_requested()) break;
            if (!entry.is_directory(ec)) continue;

            std::wstring key = toLowerWide(entry.path().lexically_normal().wstring());
            uint64_t sz = computeFolderSizeSync(entry.path(), st);
            if (!st.stop_requested()) {
                std::lock_guard lock(sizeCacheMutex_);
                folderSizeCache_[key] = sz;
            }
        }
    });
}

uint64_t FsEngine::getCachedFolderSize(const fs::path& dir, bool& ready) {
    std::wstring key = toLowerWide(dir.lexically_normal().wstring());
    std::lock_guard lock(sizeCacheMutex_);
    auto it = folderSizeCache_.find(key);
    if (it != folderSizeCache_.end()) {
        ready = true;
        return it->second;
    }
    ready = false;
    return 0;
}

void FsEngine::openTerminalAt(const fs::path& dir) {
    ShellExecuteW(nullptr, L"open", L"cmd.exe", L"/K", dir.c_str(), SW_SHOWNORMAL);
}

void FsEngine::openGitBashAt(const fs::path& dir) {
    std::wstring bashPath = L"C:\\Program Files\\Git\\git-bash.exe";
    std::error_code ec;
    if (!fs::exists(bashPath, ec)) {
        bashPath = L"C:\\Program Files (x86)\\Git\\git-bash.exe";
    }
    if (fs::exists(bashPath, ec)) {
        std::wstring args = L"--cd=\"" + dir.wstring() + L"\"";
        ShellExecuteW(nullptr, L"open", bashPath.c_str(), args.c_str(), nullptr, SW_SHOWNORMAL);
    } else {
        openTerminalAt(dir);
    }
}

void FsEngine::openInVsCode(const fs::path& path) {
    std::wstring args = L"/C code \"" + path.wstring() + L"\"";
    ShellExecuteW(nullptr, L"open", L"cmd.exe", args.c_str(), nullptr, SW_HIDE);
}

void FsEngine::copyToClipboard(const std::string& text) {
    std::wstring wtext = utf8ToWide(text);
    if (!OpenClipboard(nullptr)) return;
    EmptyClipboard();

    size_t bytes = (wtext.size() + 1) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hMem) {
        void* dst = GlobalLock(hMem);
        if (dst) {
            memcpy(dst, wtext.c_str(), bytes);
            GlobalUnlock(hMem);
            SetClipboardData(CF_UNICODETEXT, hMem);
        } else {
            GlobalFree(hMem);
        }
    }
    CloseClipboard();
}

void FsEngine::copyFileContentToClipboard(const fs::path& filePath) {
    std::ifstream in(filePath, std::ios::binary);
    if (!in) return;
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    copyToClipboard(content);
}

void FsEngine::copyItems(const std::vector<fs::path>& items, const fs::path& destDir) {
    std::error_code ec;
    for (const auto& src : items) {
        if (!fs::exists(src, ec)) continue;
        fs::path dst = destDir / src.filename();
        fs::copy(src, dst, fs::copy_options::recursive | fs::copy_options::overwrite_existing, ec);
    }
}

void FsEngine::moveItems(const std::vector<fs::path>& items, const fs::path& destDir) {
    std::error_code ec;
    for (const auto& src : items) {
        if (!fs::exists(src, ec)) continue;
        fs::path dst = destDir / src.filename();
        fs::rename(src, dst, ec);
        if (ec) {
            ec.clear();
            fs::copy(src, dst, fs::copy_options::recursive | fs::copy_options::overwrite_existing, ec);
            if (!ec) fs::remove_all(src, ec);
        }
    }
}

bool FsEngine::renameSingle(const fs::path& path, const std::string& newName) {
    if (newName.empty()) return false;
    std::error_code ec;
    fs::path dst = path.parent_path() / utf8ToWide(newName);
    if (dst == path) return true;
    fs::rename(path, dst, ec);
    return !ec;
}

void FsEngine::deleteToRecycleBin(const std::vector<fs::path>& paths) {
    if (paths.empty()) return;
    std::wstring fromBuf;
    for (const auto& p : paths) {
        fromBuf += p.wstring();
        fromBuf.push_back(L'\0');
    }
    fromBuf.push_back(L'\0');

    SHFILEOPSTRUCTW op{};
    op.wFunc = FO_DELETE;
    op.pFrom = fromBuf.c_str();
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT;
    SHFileOperationW(&op);
}

void FsEngine::deletePaths(const std::vector<fs::path>& paths) {
    std::error_code ec;
    for (const auto& p : paths) {
        if (!fs::exists(p, ec)) continue;
        fs::remove_all(p, ec);
    }
}

bool FsEngine::createNewFile(const fs::path& dir, const std::string& name, const std::string& content) {
    if (name.empty()) return false;
    std::ofstream out(dir / utf8ToWide(name), std::ios::binary);
    if (!out) return false;
    if (!content.empty()) out.write(content.data(), static_cast<std::streamsize>(content.size()));
    return true;
}

bool FsEngine::createNewFolder(const fs::path& dir, const std::string& name) {
    if (name.empty()) return false;
    std::error_code ec;
    return fs::create_directories(dir / utf8ToWide(name), ec);
}

void FsEngine::batchRename(const std::vector<fs::path>& items, const std::string& findStr,
                           const std::string& replaceStr, const std::string& prefix, int startNum) {
    std::error_code ec;
    int num = startNum;
    for (const auto& oldPath : items) {
        if (!fs::exists(oldPath, ec)) continue;
        std::string newName;
        if (!prefix.empty()) {
            std::string ext = wideToUtf8(oldPath.extension().wstring());
            newName = std::format("{}{}{}", prefix, num++, fs::is_directory(oldPath, ec) ? "" : ext);
        } else if (!findStr.empty()) {
            newName = wideToUtf8(oldPath.filename().wstring());
            size_t pos = 0;
            while ((pos = newName.find(findStr, pos)) != std::string::npos) {
                newName.replace(pos, findStr.size(), replaceStr);
                pos += replaceStr.size();
            }
        } else {
            continue;
        }
        fs::path newPath = oldPath.parent_path() / utf8ToWide(newName);
        if (newPath != oldPath) {
            fs::rename(oldPath, newPath, ec);
        }
    }
}

void FsEngine::stopDeepSearch() {
    if (searchWorker_.joinable()) {
        searchWorker_.request_stop();
        searchWorker_.join();
    }
    searching_.store(false);
}

void FsEngine::startDeepSearch(const fs::path& root, const std::string& query, bool showHidden) {
    stopDeepSearch();
    {
        std::lock_guard lock(searchMutex_);
        searchResults_.clear();
    }
    scannedCount_.store(0);
    if (query.empty()) return;

    std::wstring needleLower = toLowerWide(utf8ToWide(query));
    searching_.store(true);

    searchWorker_ = std::jthread([this, root, needleLower, showHidden](std::stop_token st) {
        std::queue<std::wstring> q;
        std::wstring rootW = root.wstring();
        if (rootW.ends_with(L'\\') && rootW.size() > 3) rootW.pop_back();
        q.push(rootW);

        while (!q.empty() && !st.stop_requested()) {
            std::wstring curr = std::move(q.front());
            q.pop();

            std::wstring pattern = curr + L"\\*";
            WIN32_FIND_DATAW ffd{};
            HANDLE hFind = FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &ffd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
            if (hFind == INVALID_HANDLE_VALUE) continue;

            do {
                if (st.stop_requested()) break;
                if (wcscmp(ffd.cFileName, L".") == 0 || wcscmp(ffd.cFileName, L"..") == 0) continue;

                bool isHidden = (ffd.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN) != 0;
                if (!showHidden && isHidden) continue;

                bool isDir = (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                std::wstring wname = ffd.cFileName;
                std::wstring fullW = curr + L"\\" + wname;
                scannedCount_.fetch_add(1, std::memory_order_relaxed);

                if (toLowerWide(wname).find(needleLower) != std::wstring::npos) {
                    std::lock_guard lock(searchMutex_);
                    searchResults_.push_back({wideToUtf8(wname), fs::path(fullW), wideToUtf8(fullW), isDir});
                    if (searchResults_.size() >= 1000) {
                        FindClose(hFind);
                        searching_.store(false);
                        return;
                    }
                }

                if (isDir && !(ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                    q.push(fullW);
                }
            } while (FindNextFileW(hFind, &ffd));

            FindClose(hFind);
        }

        searching_.store(false);
    });
}

std::vector<SearchResult> FsEngine::getSearchResults() {
    std::lock_guard lock(searchMutex_);
    return searchResults_;
}

std::vector<ArtifactEntry> FsEngine::scanBuildArtifacts(const fs::path& root) {
    static const std::unordered_set<std::wstring> artifactNames = {
        L"build", L"node_modules", L"target", L"__pycache__", L".vs", L"obj", L"dist", L".gradle"
    };

    std::vector<ArtifactEntry> found;
    std::error_code ec;
    std::queue<fs::path> q;
    q.push(root);

    while (!q.empty()) {
        fs::path curr = std::move(q.front());
        q.pop();

        for (const auto& entry : fs::directory_iterator(curr, fs::directory_options::skip_permission_denied, ec)) {
            if (!entry.is_directory(ec)) continue;
            std::wstring nameLower = toLowerWide(entry.path().filename().wstring());
            if (artifactNames.contains(nameLower)) {
                ArtifactEntry item;
                item.name = wideToUtf8(entry.path().filename().wstring());
                item.fullPath = entry.path();
                item.relativePath = wideToUtf8(fs::relative(entry.path(), root, ec).wstring());
                item.size = computeFolderSizeSync(entry.path());
                found.push_back(std::move(item));
            } else if (nameLower != L".git") {
                q.push(entry.path());
            }
        }
    }

    std::sort(found.begin(), found.end(), [](const ArtifactEntry& a, const ArtifactEntry& b) {
        return a.size > b.size;
    });
    return found;
}

std::vector<DuplicateGroup> FsEngine::findDuplicates(const fs::path& root) {
    std::unordered_map<uint64_t, std::vector<fs::path>> bySize;
    std::error_code ec;
    for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec), end;
         it != end && !ec; it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        uint64_t sz = it->file_size(ec);
        if (sz > 0) bySize[sz].push_back(it->path());
    }

    std::vector<DuplicateGroup> groups;
    for (const auto& [sz, files] : bySize) {
        if (files.size() < 2) continue;
        std::unordered_map<std::string, std::vector<fs::path>> byHash;
        for (const auto& f : files) {
            std::string h = computeSha256(f);
            if (!h.empty()) byHash[h].push_back(f);
        }
        for (auto& [hash, dupFiles] : byHash) {
            if (dupFiles.size() >= 2) {
                groups.push_back({sz, hash, std::move(dupFiles)});
            }
        }
    }

    std::sort(groups.begin(), groups.end(), [](const DuplicateGroup& a, const DuplicateGroup& b) {
        return a.fileSize > b.fileSize;
    });
    return groups;
}