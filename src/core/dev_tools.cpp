#include "core/dev_tools.hpp"
#include "core/fs_engine.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <restartmanager.h>
#include <capstone/capstone.h>

#include <algorithm>
#include <cctype>
#include <format>
#include <fstream>
#include <queue>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

#pragma comment(lib, "rstrtmgr.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

std::string getProcessExePath(uint32_t pid) {
    if (pid == 0) return "System Idle Process";
    if (pid == 4) return "System";
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return "<Нет доступа>";
    wchar_t buf[MAX_PATH * 2]{};
    DWORD sz = MAX_PATH * 2;
    std::string res = "<Неизвестно>";
    if (QueryFullProcessImageNameW(hProc, 0, buf, &sz)) {
        res = FsEngine::wideToUtf8(buf);
    }
    CloseHandle(hProc);
    return res;
}

std::string tcpStateToString(DWORD state) {
    switch (state) {
        case MIB_TCP_STATE_CLOSED: return "CLOSED";
        case MIB_TCP_STATE_LISTEN: return "LISTEN";
        case MIB_TCP_STATE_SYN_SENT: return "SYN_SENT";
        case MIB_TCP_STATE_SYN_RCVD: return "SYN_RCVD";
        case MIB_TCP_STATE_ESTAB: return "ESTABLISHED";
        case MIB_TCP_STATE_FIN_WAIT1: return "FIN_WAIT1";
        case MIB_TCP_STATE_FIN_WAIT2: return "FIN_WAIT2";
        case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
        case MIB_TCP_STATE_CLOSING: return "CLOSING";
        case MIB_TCP_STATE_LAST_ACK: return "LAST_ACK";
        case MIB_TCP_STATE_TIME_WAIT: return "TIME_WAIT";
        case MIB_TCP_STATE_DELETE_TCB: return "DELETE_TCB";
        default: return "UNKNOWN";
    }
}

std::vector<std::string> readLinesCapped(const fs::path& filePath, size_t maxLines) {
    std::vector<std::string> lines;
    std::ifstream in(filePath, std::ios::binary);
    if (!in) return lines;
    std::string line;
    while (lines.size() < maxLines && std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
    }
    return lines;
}

std::string expandEnvStringUtf8(const std::string& raw) {
    std::wstring wraw = FsEngine::utf8ToWide(raw);
    DWORD needed = ExpandEnvironmentStringsW(wraw.c_str(), nullptr, 0);
    if (needed == 0) return raw;
    std::wstring wexp(needed, L'\0');
    ExpandEnvironmentStringsW(wraw.c_str(), wexp.data(), needed);
    if (!wexp.empty() && wexp.back() == L'\0') wexp.pop_back();
    return FsEngine::wideToUtf8(wexp);
}

std::vector<std::string> splitPathList(const std::string& pathStr) {
    std::vector<std::string> items;
    size_t start = 0;
    while (start <= pathStr.size()) {
        size_t end = pathStr.find(';', start);
        if (end == std::string::npos) end = pathStr.size();
        std::string token = pathStr.substr(start, end - start);
        if (!token.empty()) {
            items.push_back(std::move(token));
        }
        start = end + 1;
    }
    return items;
}

std::string readRegistryPath(HKEY rootKey, const wchar_t* subKey) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(rootKey, subKey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) return {};
    DWORD type = 0;
    DWORD bytes = 0;
    std::string result;
    if (RegQueryValueExW(hKey, L"Path", nullptr, &type, nullptr, &bytes) == ERROR_SUCCESS && bytes > 0) {
        std::wstring buf(bytes / sizeof(wchar_t), L'\0');
        if (RegQueryValueExW(hKey, L"Path", nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &bytes) == ERROR_SUCCESS) {
            while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
            result = FsEngine::wideToUtf8(buf);
        }
    }
    RegCloseKey(hKey);
    return result;
}

bool writeRegistryPath(HKEY rootKey, const wchar_t* subKey, const std::string& joined) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(rootKey, subKey, 0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) return false;
    std::wstring wval = FsEngine::utf8ToWide(joined);
    DWORD bytes = static_cast<DWORD>((wval.size() + 1) * sizeof(wchar_t));
    LSTATUS st = RegSetValueExW(hKey, L"Path", 0, REG_EXPAND_SZ, reinterpret_cast<const BYTE*>(wval.c_str()), bytes);
    RegCloseKey(hKey);
    return st == ERROR_SUCCESS;
}

DWORD rvaToOffsetPe(DWORD rva, const IMAGE_SECTION_HEADER* sections, WORD count) {
    for (WORD i = 0; i < count; ++i) {
        DWORD start = sections[i].VirtualAddress;
        DWORD sz = std::max(sections[i].Misc.VirtualSize, sections[i].SizeOfRawData);
        if (rva >= start && rva < start + sz) {
            return (rva - start) + sections[i].PointerToRawData;
        }
    }
    return 0;
}

std::string sanitizeIdent(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (unsigned char c : raw) {
        if (std::isalnum(c) || c == '_') out.push_back(static_cast<char>(c));
        else out.push_back('_');
    }
    if (out.empty() || std::isdigit(static_cast<unsigned char>(out[0]))) {
        out = "sym_" + out;
    }
    return out;
}

std::string escapeCString(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c >= 32 && c < 127) out.push_back(static_cast<char>(c));
        else out += std::format("\\x{:02X}", c);
    }
    return out;
}

struct ParsedPeSection {
    std::string name;
    uint32_t virtualAddress = 0;
    uint32_t rawOffset = 0;
    uint32_t rawSize = 0;
    uint32_t characteristics = 0;
};

struct ParsedPeImport {
    std::string dllName;
    std::vector<std::string> functions;
};

struct ParsedPeData {
    bool valid = false;
    bool is64 = true;
    uint16_t machine = 0;
    uint16_t subsystem = 0;
    uint64_t imageBase = 0;
    uint32_t entryPointRva = 0;
    std::vector<ParsedPeSection> sections;
    std::vector<ParsedPeImport> imports;
    std::vector<std::pair<uint64_t, std::string>> strings;
};

ParsedPeData extractFullPeData(const std::vector<uint8_t>& fileBytes, bool extractStrings) {
    ParsedPeData pe;
    if (fileBytes.size() < sizeof(IMAGE_DOS_HEADER)) return pe;

    const uint8_t* base = fileBytes.data();
    size_t size = fileBytes.size();

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return pe;
    if (static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > size) return pe;

    if (*reinterpret_cast<const DWORD*>(base + dos->e_lfanew) != IMAGE_NT_SIGNATURE) return pe;

    const auto* fileHdr = reinterpret_cast<const IMAGE_FILE_HEADER*>(base + dos->e_lfanew + sizeof(DWORD));
    pe.machine = fileHdr->Machine;

    const uint8_t* optPtr = reinterpret_cast<const uint8_t*>(fileHdr) + sizeof(IMAGE_FILE_HEADER);
    if (optPtr + sizeof(WORD) > base + size) return pe;
    WORD magic = *reinterpret_cast<const WORD*>(optPtr);

    DWORD importRva = 0;
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        if (optPtr + sizeof(IMAGE_OPTIONAL_HEADER64) > base + size) return pe;
        const auto* opt64 = reinterpret_cast<const IMAGE_OPTIONAL_HEADER64*>(optPtr);
        pe.is64 = true;
        pe.imageBase = opt64->ImageBase;
        pe.entryPointRva = opt64->AddressOfEntryPoint;
        pe.subsystem = opt64->Subsystem;
        if (opt64->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) {
            importRva = opt64->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        }
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        if (optPtr + sizeof(IMAGE_OPTIONAL_HEADER32) > base + size) return pe;
        const auto* opt32 = reinterpret_cast<const IMAGE_OPTIONAL_HEADER32*>(optPtr);
        pe.is64 = false;
        pe.imageBase = opt32->ImageBase;
        pe.entryPointRva = opt32->AddressOfEntryPoint;
        pe.subsystem = opt32->Subsystem;
        if (opt32->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) {
            importRva = opt32->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        }
    } else {
        return pe;
    }

    const auto* secHdrs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(optPtr + fileHdr->SizeOfOptionalHeader);
    if (reinterpret_cast<const uint8_t*>(secHdrs + fileHdr->NumberOfSections) > base + size) return pe;

    for (WORD i = 0; i < fileHdr->NumberOfSections; ++i) {
        char secName[9]{};
        memcpy(secName, secHdrs[i].Name, 8);
        pe.sections.push_back({
            secName,
            secHdrs[i].VirtualAddress,
            secHdrs[i].PointerToRawData,
            secHdrs[i].SizeOfRawData,
            secHdrs[i].Characteristics
        });
    }

    if (importRva != 0) {
        DWORD impOff = rvaToOffsetPe(importRva, secHdrs, fileHdr->NumberOfSections);
        if (impOff > 0 && impOff + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= size) {
            const auto* impDesc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + impOff);
            while (reinterpret_cast<const uint8_t*>(impDesc + 1) <= base + size && impDesc->Name != 0) {
                DWORD dllNameOff = rvaToOffsetPe(impDesc->Name, secHdrs, fileHdr->NumberOfSections);
                if (dllNameOff > 0 && dllNameOff < size) {
                    const char* rawDll = reinterpret_cast<const char*>(base + dllNameOff);
                    std::string dllName(rawDll, strnlen(rawDll, std::min<size_t>(size - dllNameOff, 256)));
                    ParsedPeImport impEntry{dllName, {}};

                    DWORD thunkRva = impDesc->OriginalFirstThunk ? impDesc->OriginalFirstThunk : impDesc->FirstThunk;
                    DWORD thunkOff = rvaToOffsetPe(thunkRva, secHdrs, fileHdr->NumberOfSections);
                    if (thunkOff > 0 && thunkOff < size) {
                        if (pe.is64) {
                            const auto* thunk = reinterpret_cast<const uint64_t*>(base + thunkOff);
                            while (reinterpret_cast<const uint8_t*>(thunk + 1) <= base + size && *thunk != 0) {
                                if ((*thunk & IMAGE_ORDINAL_FLAG64) == 0) {
                                    DWORD hintOff = rvaToOffsetPe(static_cast<DWORD>(*thunk & 0x7FFFFFFF), secHdrs, fileHdr->NumberOfSections);
                                    if (hintOff > 0 && hintOff + 2 < size) {
                                        const char* fn = reinterpret_cast<const char*>(base + hintOff + 2);
                                        impEntry.functions.emplace_back(fn, strnlen(fn, std::min<size_t>(size - hintOff - 2, 256)));
                                    }
                                }
                                thunk++;
                            }
                        } else {
                            const auto* thunk = reinterpret_cast<const uint32_t*>(base + thunkOff);
                            while (reinterpret_cast<const uint8_t*>(thunk + 1) <= base + size && *thunk != 0) {
                                if ((*thunk & IMAGE_ORDINAL_FLAG32) == 0) {
                                    DWORD hintOff = rvaToOffsetPe(*thunk & 0x7FFFFFFF, secHdrs, fileHdr->NumberOfSections);
                                    if (hintOff > 0 && hintOff + 2 < size) {
                                        const char* fn = reinterpret_cast<const char*>(base + hintOff + 2);
                                        impEntry.functions.emplace_back(fn, strnlen(fn, std::min<size_t>(size - hintOff - 2, 256)));
                                    }
                                }
                                thunk++;
                            }
                        }
                    }
                    pe.imports.push_back(std::move(impEntry));
                }
                impDesc++;
            }
        }
    }

    if (extractStrings) {
        for (const auto& sec : pe.sections) {
            if (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) continue;
            if (sec.rawOffset == 0 || sec.rawOffset + sec.rawSize > size) continue;

            std::string current;
            uint64_t strStartVa = 0;
            for (uint32_t offset = 0; offset < sec.rawSize; ++offset) {
                uint8_t b = base[sec.rawOffset + offset];
                if (b >= 32 && b < 127) {
                    if (current.empty()) {
                        strStartVa = pe.imageBase + sec.virtualAddress + offset;
                    }
                    current.push_back(static_cast<char>(b));
                } else {
                    if (current.size() >= 5 && current.size() <= 200) {
                        pe.strings.emplace_back(strStartVa, current);
                        if (pe.strings.size() >= 3000) break;
                    }
                    current.clear();
                }
            }
            if (pe.strings.size() >= 3000) break;
        }
    }

    pe.valid = true;
    return pe;
}

}

DevToolsEngine::DevToolsEngine() = default;

DevToolsEngine::~DevToolsEngine() {
    stopGrep();
    stopProjectCommand();
    stopDisassembly();
}

std::vector<LockingProcessInfo> DevToolsEngine::getLockingProcesses(const fs::path& filePath) {
    std::vector<LockingProcessInfo> result;
    DWORD session = 0;
    wchar_t sessionKey[CCH_RM_SESSION_KEY + 1]{};

    if (RmStartSession(&session, 0, sessionKey) != ERROR_SUCCESS) return result;

    std::wstring pathW = filePath.wstring();
    LPCWSTR files[] = {pathW.c_str()};
    if (RmRegisterResources(session, 1, files, 0, nullptr, 0, nullptr) == ERROR_SUCCESS) {
        UINT procInfoNeeded = 0;
        UINT procInfo = 0;
        DWORD rebootReasons = RmRebootReasonNone;
        DWORD status = RmGetList(session, &procInfoNeeded, &procInfo, nullptr, &rebootReasons);
        if (status == ERROR_MORE_DATA && procInfoNeeded > 0) {
            std::vector<RM_PROCESS_INFO> infos(procInfoNeeded);
            procInfo = procInfoNeeded;
            if (RmGetList(session, &procInfoNeeded, &procInfo, infos.data(), &rebootReasons) == ERROR_SUCCESS) {
                for (UINT i = 0; i < procInfo; ++i) {
                    LockingProcessInfo item;
                    item.pid = infos[i].Process.dwProcessId;
                    item.appName = FsEngine::wideToUtf8(infos[i].strAppName);
                    item.exePath = getProcessExePath(item.pid);
                    result.push_back(std::move(item));
                }
            }
        }
    }

    RmEndSession(session);
    return result;
}

bool DevToolsEngine::killProcessByPid(uint32_t pid) {
    if (pid <= 4) return false;
    HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!hProc) return false;
    BOOL ok = TerminateProcess(hProc, 1);
    CloseHandle(hProc);
    return ok != FALSE;
}

std::vector<PortBindingInfo> DevToolsEngine::getActiveTcpPorts() {
    std::vector<PortBindingInfo> ports;
    DWORD size = 0;
    GetExtendedTcpTable(nullptr, &size, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (size == 0) return ports;

    std::vector<uint8_t> buffer(size);
    auto* table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buffer.data());
    if (GetExtendedTcpTable(table, &size, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR) {
        return ports;
    }

    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto& row = table->table[i];
        PortBindingInfo info;
        info.port = ntohs(static_cast<u_short>(row.dwLocalPort));
        info.state = tcpStateToString(row.dwState);
        info.pid = row.dwOwningPid;
        info.exePath = getProcessExePath(info.pid);
        info.processName = fs::path(FsEngine::utf8ToWide(info.exePath)).filename().string();
        if (info.processName.empty()) info.processName = info.exePath;
        ports.push_back(std::move(info));
    }

    std::sort(ports.begin(), ports.end(), [](const PortBindingInfo& a, const PortBindingInfo& b) {
        if ((a.state == "LISTEN") != (b.state == "LISTEN")) return (a.state == "LISTEN") > (b.state == "LISTEN");
        return a.port < b.port;
    });

    return ports;
}

std::vector<DiffLine> DevToolsEngine::computeDiff(const fs::path& leftFile, const fs::path& rightFile) {
    auto a = readLinesCapped(leftFile, 1800);
    auto b = readLinesCapped(rightFile, 1800);
    size_t n = a.size();
    size_t m = b.size();

    std::vector<uint16_t> dp((n + 1) * (m + 1), 0);
    auto at = [&](size_t i, size_t j) -> uint16_t& { return dp[i * (m + 1) + j]; };

    for (size_t i = n; i > 0; --i) {
        for (size_t j = m; j > 0; --j) {
            if (a[i - 1] == b[j - 1]) {
                at(i - 1, j - 1) = at(i, j) + 1;
            } else {
                at(i - 1, j - 1) = std::max(at(i, j - 1), at(i - 1, j));
            }
        }
    }

    std::vector<DiffLine> diff;
    size_t i = 0, j = 0;
    while (i < n && j < m) {
        if (a[i] == b[j]) {
            diff.push_back({DiffLine::Op::Equal, static_cast<int>(i + 1), static_cast<int>(j + 1), a[i]});
            ++i;
            ++j;
        } else if (at(i + 1, j) >= at(i, j + 1)) {
            diff.push_back({DiffLine::Op::Remove, static_cast<int>(i + 1), 0, a[i]});
            ++i;
        } else {
            diff.push_back({DiffLine::Op::Add, 0, static_cast<int>(j + 1), b[j]});
            ++j;
        }
    }
    while (i < n) {
        diff.push_back({DiffLine::Op::Remove, static_cast<int>(i + 1), 0, a[i]});
        ++i;
    }
    while (j < m) {
        diff.push_back({DiffLine::Op::Add, 0, static_cast<int>(j + 1), b[j]});
        ++j;
    }

    return diff;
}

void DevToolsEngine::stopGrep() {
    if (grepWorker_.joinable()) {
        grepWorker_.request_stop();
        grepWorker_.join();
    }
    grepping_.store(false);
}

void DevToolsEngine::startGrep(const fs::path& root, const std::string& query, bool caseSensitive) {
    stopGrep();
    {
        std::lock_guard lock(grepMutex_);
        grepResults_.clear();
    }
    grepScannedFiles_.store(0);
    if (query.empty()) return;

    static const std::unordered_set<std::wstring> ignoredDirs = {
        L".git", L"build", L"node_modules", L".vs", L"target", L"__pycache__", L"obj", L".gradle"
    };

    std::string needle = query;
    if (!caseSensitive) {
        needle = FsEngine::wideToUtf8(FsEngine::toLowerWide(FsEngine::utf8ToWide(query)));
    }

    grepping_.store(true);
    grepWorker_ = std::jthread([this, root, needle, caseSensitive](std::stop_token st) {
        std::queue<std::wstring> q;
        std::wstring rootW = root.wstring();
        if (rootW.ends_with(L'\\') && rootW.size() > 3) rootW.pop_back();
        q.push(rootW);

        while (!q.empty() && !st.stop_requested()) {
            std::wstring curr = std::move(q.front());
            q.pop();

            std::wstring pattern = curr + L"\\*";
            WIN32_FIND_DATAW ffd;
            HANDLE hFind = FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &ffd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
            if (hFind == INVALID_HANDLE_VALUE) continue;

            do {
                if (st.stop_requested()) break;
                if (wcscmp(ffd.cFileName, L".") == 0 || wcscmp(ffd.cFileName, L"..") == 0) continue;

                std::wstring wname = ffd.cFileName;
                std::wstring fullW = curr + L"\\" + wname;

                if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    if (!(ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                        if (!ignoredDirs.contains(FsEngine::toLowerWide(wname))) {
                            q.push(fullW);
                        }
                    }
                    continue;
                }

                uint64_t fsize = (static_cast<uint64_t>(ffd.nFileSizeHigh) << 32) | ffd.nFileSizeLow;
                if (fsize == 0 || fsize > 4 * 1024 * 1024) continue;

                grepScannedFiles_.fetch_add(1, std::memory_order_relaxed);

                std::ifstream in(fs::path(fullW), std::ios::binary);
                if (!in) continue;

                char probe[512];
                in.read(probe, sizeof(probe));
                std::streamsize probeLen = in.gcount();
                bool isBinary = false;
                for (std::streamsize k = 0; k < probeLen; ++k) {
                    if (probe[k] == '\0') {
                        isBinary = true;
                        break;
                    }
                }
                if (isBinary) continue;

                in.clear();
                in.seekg(0);

                std::string line;
                int lineNum = 0;
                std::error_code ec;
                fs::path rel = fs::relative(fullW, root, ec);
                std::string relUtf8 = ec ? FsEngine::wideToUtf8(fullW) : FsEngine::wideToUtf8(rel.wstring());

                while (std::getline(in, line) && !st.stop_requested()) {
                    lineNum++;
                    if (!line.empty() && line.back() == '\r') line.pop_back();

                    bool matched = false;
                    if (caseSensitive) {
                        matched = line.find(needle) != std::string::npos;
                    } else {
                        std::string lowerLine = FsEngine::wideToUtf8(FsEngine::toLowerWide(FsEngine::utf8ToWide(line)));
                        matched = lowerLine.find(needle) != std::string::npos;
                    }

                    if (matched) {
                        std::string trimmed = line;
                        size_t firstChar = trimmed.find_first_not_of(" \t");
                        if (firstChar != std::string::npos) trimmed = trimmed.substr(firstChar);
                        if (trimmed.size() > 140) trimmed = trimmed.substr(0, 140) + "...";

                        std::lock_guard lock(grepMutex_);
                        grepResults_.push_back({fs::path(fullW), relUtf8, lineNum, trimmed});
                        if (grepResults_.size() >= 1000) {
                            FindClose(hFind);
                            grepping_.store(false);
                            return;
                        }
                    }
                }
            } while (FindNextFileW(hFind, &ffd));

            FindClose(hFind);
        }

        grepping_.store(false);
    });
}

std::vector<GrepMatch> DevToolsEngine::getGrepResults() {
    std::lock_guard lock(grepMutex_);
    return grepResults_;
}

std::vector<ProjectCommand> DevToolsEngine::detectProjectCommands(const fs::path& dir) {
    std::vector<ProjectCommand> cmds;
    std::error_code ec;

    if (fs::exists(dir / L"CMakeLists.txt", ec)) {
        cmds.push_back({"CMake Configure", "cmake -B build"});
        cmds.push_back({"CMake Build", "cmake --build build --config Release"});
    }
    if (fs::exists(dir / L"gradlew.bat", ec)) {
        cmds.push_back({"Gradle Build", "gradlew.bat build"});
    }
    if (fs::exists(dir / L"Cargo.toml", ec)) {
        cmds.push_back({"Cargo Check", "cargo check"});
        cmds.push_back({"Cargo Build", "cargo build"});
    }
    if (fs::exists(dir / L"Makefile", ec)) {
        cmds.push_back({"Make", "make"});
    }
    if (fs::exists(dir / L"package.json", ec)) {
        std::ifstream in(dir / L"package.json");
        std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        size_t scriptsPos = content.find("\"scripts\"");
        if (scriptsPos != std::string::npos) {
            size_t braceOpen = content.find('{', scriptsPos);
            size_t braceClose = content.find('}', braceOpen);
            if (braceOpen != std::string::npos && braceClose != std::string::npos) {
                std::string block = content.substr(braceOpen + 1, braceClose - braceOpen - 1);
                size_t p = 0;
                int added = 0;
                while (p < block.size() && added < 4) {
                    size_t q1 = block.find('"', p);
                    if (q1 == std::string::npos) break;
                    size_t q2 = block.find('"', q1 + 1);
                    if (q2 == std::string::npos) break;
                    std::string scriptName = block.substr(q1 + 1, q2 - q1 - 1);
                    size_t colon = block.find(':', q2);
                    size_t comma = block.find('\n', colon);
                    if (!scriptName.empty()) {
                        cmds.push_back({"npm: " + scriptName, "npm run " + scriptName});
                        added++;
                    }
                    if (comma == std::string::npos) break;
                    p = comma + 1;
                }
            }
        }
    }

    return cmds;
}

void DevToolsEngine::stopProjectCommand() {
    if (activeCmdPid_ != 0) {
        killProcessByPid(activeCmdPid_);
        activeCmdPid_ = 0;
    }
    if (runnerWorker_.joinable()) {
        runnerWorker_.request_stop();
        runnerWorker_.join();
    }
    cmdRunning_.store(false);
}

void DevToolsEngine::runProjectCommand(const fs::path& workDir, const std::string& command) {
    stopProjectCommand();
    {
        std::lock_guard lock(runnerMutex_);
        runnerLines_.clear();
        runnerLines_.push_back("> " + command);
    }

    cmdRunning_.store(true);
    runnerWorker_ = std::jthread([this, workDir, command](std::stop_token st) {
        SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
        HANDLE hRead = nullptr, hWrite = nullptr;
        if (!CreatePipe(&hRead, &hWrite, &sa, 0)) {
            cmdRunning_.store(false);
            return;
        }
        SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
        si.wShowWindow = SW_HIDE;
        si.hStdOutput = hWrite;
        si.hStdError = hWrite;

        PROCESS_INFORMATION pi{};
        std::wstring cmdLine = L"cmd.exe /C " + FsEngine::utf8ToWide(command);

        if (CreateProcessW(nullptr, cmdLine.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, workDir.c_str(), &si, &pi)) {
            activeCmdPid_ = pi.dwProcessId;
            CloseHandle(hWrite);
            hWrite = nullptr;

            char buf[512];
            DWORD bytesRead = 0;
            std::string pending;

            while (!st.stop_requested() && ReadFile(hRead, buf, sizeof(buf) - 1, &bytesRead, nullptr) && bytesRead > 0) {
                buf[bytesRead] = '\0';
                pending += buf;
                size_t nl = 0;
                while ((nl = pending.find('\n')) != std::string::npos) {
                    std::string line = pending.substr(0, nl);
                    if (!line.empty() && line.back() == '\r') line.pop_back();
                    pending.erase(0, nl + 1);

                    std::lock_guard lock(runnerMutex_);
                    runnerLines_.push_back(std::move(line));
                    if (runnerLines_.size() > 2000) runnerLines_.erase(runnerLines_.begin());
                }
            }

            if (!pending.empty()) {
                std::lock_guard lock(runnerMutex_);
                runnerLines_.push_back(std::move(pending));
            }

            WaitForSingleObject(pi.hProcess, INFINITE);
            DWORD exitCode = 0;
            GetExitCodeProcess(pi.hProcess, &exitCode);

            {
                std::lock_guard lock(runnerMutex_);
                runnerLines_.push_back(std::format("[Процесс завершён с кодом {}]", exitCode));
            }

            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            activeCmdPid_ = 0;
        } else {
            std::lock_guard lock(runnerMutex_);
            runnerLines_.push_back("[Ошибка запуска команды]");
        }

        if (hWrite) CloseHandle(hWrite);
        CloseHandle(hRead);
        cmdRunning_.store(false);
    });
}

std::vector<std::string> DevToolsEngine::getCommandOutput() {
    std::lock_guard lock(runnerMutex_);
    return runnerLines_;
}

void DevToolsEngine::clearCommandOutput() {
    std::lock_guard lock(runnerMutex_);
    runnerLines_.clear();
}

std::vector<PathVarEntry> DevToolsEngine::loadEnvironmentPaths() {
    std::vector<PathVarEntry> entries;
    std::unordered_set<std::wstring> seen;

    auto processList = [&](const std::string& rawJoined, bool isSys) {
        std::error_code ec;
        for (const auto& item : splitPathList(rawJoined)) {
            PathVarEntry entry;
            entry.rawValue = item;
            entry.expandedValue = expandEnvStringUtf8(item);
            entry.isSystem = isSys;

            std::wstring norm = FsEngine::toLowerWide(FsEngine::utf8ToWide(entry.expandedValue));
            while (norm.size() > 3 && norm.ends_with(L'\\')) norm.pop_back();

            entry.exists = fs::exists(fs::path(FsEngine::utf8ToWide(entry.expandedValue)), ec);
            entry.isDuplicate = seen.contains(norm);
            seen.insert(norm);

            entries.push_back(std::move(entry));
        }
    };

    processList(readRegistryPath(HKEY_CURRENT_USER, L"Environment"), false);
    processList(readRegistryPath(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"), true);

    return entries;
}

bool DevToolsEngine::saveEnvironmentPaths(const std::vector<PathVarEntry>& entries) {
    std::string userJoined;
    std::string sysJoined;

    for (const auto& e : entries) {
        if (e.isSystem) {
            if (!sysJoined.empty()) sysJoined += ';';
            sysJoined += e.rawValue;
        } else {
            if (!userJoined.empty()) userJoined += ';';
            userJoined += e.rawValue;
        }
    }

    bool okUser = writeRegistryPath(HKEY_CURRENT_USER, L"Environment", userJoined);
    writeRegistryPath(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", sysJoined);
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, reinterpret_cast<LPARAM>(L"Environment"), SMTO_ABORTIFHUNG, 500, nullptr);
    return okUser;
}

void DevToolsEngine::stopDisassembly() {
    if (disasmWorker_.joinable()) {
        disasmWorker_.request_stop();
        disasmWorker_.join();
    }
    disassembling_.store(false);
}

DisasmResult DevToolsEngine::getDisasmResult() {
    std::lock_guard lock(disasmMutex_);
    return disasmResult_;
}

void DevToolsEngine::startDisassembly(const fs::path& peFile, const DisasmOptions& options) {
    stopDisassembly();
    {
        std::lock_guard lock(disasmMutex_);
        disasmResult_ = {};
    }
    disasmProgress_.store(0);
    disassembling_.store(true);

    disasmWorker_ = std::jthread([this, peFile, options](std::stop_token st) {
        DisasmResult res;

        std::ifstream in(peFile, std::ios::binary | std::ios::ate);
        if (!in) {
            res.statusMessage = "Не удалось открыть входной файл.";
            std::lock_guard lock(disasmMutex_);
            disasmResult_ = std::move(res);
            disassembling_.store(false);
            return;
        }

        std::streamsize fileSize = in.tellg();
        in.seekg(0);
        std::vector<uint8_t> fileBytes(static_cast<size_t>(fileSize));
        in.read(reinterpret_cast<char*>(fileBytes.data()), fileSize);

        ParsedPeData pe = extractFullPeData(fileBytes, options.extractStrings);
        if (!pe.valid) {
            res.statusMessage = "Файл не является корректным PE-исполняемым файлом (.exe / .dll).";
            std::lock_guard lock(disasmMutex_);
            disasmResult_ = std::move(res);
            disassembling_.store(false);
            return;
        }

        cs_arch arch = CS_ARCH_X86;
        cs_mode mode = pe.is64 ? CS_MODE_64 : CS_MODE_32;
        if (pe.machine == IMAGE_FILE_MACHINE_ARM64) {
            arch = CS_ARCH_ARM64;
            mode = CS_MODE_ARM;
            res.architecture = "ARM64";
        } else {
            res.architecture = pe.is64 ? "x64 (AMD64)" : "x86 (32-bit)";
        }

        csh handle = 0;
        if (cs_open(arch, mode, &handle) != CS_ERR_OK) {
            res.statusMessage = "Ошибка инициализации дизассемблера Capstone.";
            std::lock_guard lock(disasmMutex_);
            disasmResult_ = std::move(res);
            disassembling_.store(false);
            return;
        }
        cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
        if (arch == CS_ARCH_X86) {
            cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
        }

        struct DisasmInsn {
            uint64_t address = 0;
            std::string bytesHex;
            std::string mnemonic;
            std::string opStr;
            uint64_t branchTarget = 0;
        };

        std::vector<DisasmInsn> instructions;
        std::unordered_set<uint64_t> labelTargets;
        uint64_t entryVa = pe.imageBase + pe.entryPointRva;
        labelTargets.insert(entryVa);

        for (const auto& sec : pe.sections) {
            if (st.stop_requested()) break;
            if (!(sec.characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
            if (sec.rawOffset == 0 || sec.rawOffset + sec.rawSize > fileBytes.size()) continue;

            const uint8_t* codePtr = fileBytes.data() + sec.rawOffset;
            size_t codeSize = sec.rawSize;
            uint64_t address = pe.imageBase + sec.virtualAddress;

            cs_insn* insn = cs_malloc(handle);
            while (codeSize > 0 && instructions.size() < options.maxInstructions && !st.stop_requested()) {
                if (!cs_disasm_iter(handle, &codePtr, &codeSize, &address, insn)) {
                    codePtr++;
                    codeSize--;
                    address++;
                    continue;
                }

                DisasmInsn item;
                item.address = insn->address;
                item.mnemonic = insn->mnemonic;
                item.opStr = insn->op_str;

                if (options.includeHexBytes) {
                    for (uint16_t b = 0; b < insn->size; ++b) {
                        item.bytesHex += std::format("{:02X}", insn->bytes[b]);
                    }
                }

                if (options.generateLabels && insn->detail) {
                    for (uint8_t g = 0; g < insn->detail->groups_count; ++g) {
                        uint8_t grp = insn->detail->groups[g];
                        if (grp == CS_GRP_JUMP || grp == CS_GRP_CALL) {
                            if (arch == CS_ARCH_X86 && insn->detail->x86.op_count > 0 &&
                                insn->detail->x86.operands[0].type == X86_OP_IMM) {
                                uint64_t target = static_cast<uint64_t>(insn->detail->x86.operands[0].imm);
                                item.branchTarget = target;
                                labelTargets.insert(target);
                            }
                        }
                    }
                }

                instructions.push_back(std::move(item));
                disasmProgress_.store(instructions.size(), std::memory_order_relaxed);
            }
            cs_free(insn, 1);
        }

        cs_close(&handle);

        if (st.stop_requested()) {
            res.statusMessage = "Дизассемблирование прервано пользователем.";
            std::lock_guard lock(disasmMutex_);
            disasmResult_ = std::move(res);
            disassembling_.store(false);
            return;
        }

        std::error_code ec;
        fs::path outDir = options.outputDir;
        fs::create_directories(outDir / L"src", ec);
        if (ec) {
            res.statusMessage = "Не удалось создать выходную директорию проекта.";
            std::lock_guard lock(disasmMutex_);
            disasmResult_ = std::move(res);
            disassembling_.store(false);
            return;
        }

        std::string projName = sanitizeIdent(FsEngine::wideToUtf8(peFile.stem().wstring()));
        size_t totalImports = 0;
        for (const auto& imp : pe.imports) totalImports += imp.functions.size();

        if (options.format == DisasmProjectFormat::CppCMake) {
            std::ofstream cmake(outDir / L"CMakeLists.txt");
            cmake << "cmake_minimum_required(VERSION 3.20)\n";
            cmake << std::format("project({}_Reconstructed LANGUAGES CXX)\n\n", projName);
            cmake << "set(CMAKE_CXX_STANDARD 20)\n";
            cmake << "set(CMAKE_CXX_STANDARD_REQUIRED ON)\n\n";
            cmake << std::format("add_executable({} src/main.cpp)\n", projName);
            cmake << std::format("target_include_directories({} PRIVATE src)\n", projName);
            if (pe.subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI) {
                cmake << std::format("set_target_properties({} PROPERTIES WIN32_EXECUTABLE TRUE)\n", projName);
            }

            std::ofstream bat(outDir / L"build.bat");
            bat << "@echo off\r\n";
            bat << "cmake -B build\r\n";
            bat << "cmake --build build --config Release\r\n";
            bat << "pause\r\n";

            std::ofstream hdr(outDir / L"src" / L"pe_reconstructed.hpp");
            hdr << "#pragma once\n#include <cstdint>\n#include <string>\n#include <vector>\n\n";
            hdr << "namespace reconstructed {\n\n";
            hdr << std::format("inline constexpr uint64_t kImageBase = 0x{:X}ULL;\n", pe.imageBase);
            hdr << std::format("inline constexpr uint32_t kEntryPointRva = 0x{:X}U;\n\n", pe.entryPointRva);

            hdr << "struct ImportSymbol { const char* dll; const char* func; };\n";
            hdr << "inline const std::vector<ImportSymbol> kImports = {\n";
            for (const auto& imp : pe.imports) {
                for (const auto& fn : imp.functions) {
                    hdr << std::format("    {{\"{}\", \"{}\"}},\n", escapeCString(imp.dllName), escapeCString(fn));
                }
            }
            hdr << "};\n\n";

            if (options.extractStrings) {
                hdr << "struct ExtractedString { uint64_t va; const char* value; };\n";
                hdr << "inline const std::vector<ExtractedString> kStrings = {\n";
                for (const auto& [va, str] : pe.strings) {
                    hdr << std::format("    {{0x{:X}ULL, \"{}\"}},\n", va, escapeCString(str));
                }
                hdr << "};\n\n";
            }
            hdr << "void entry_point();\n\n} // namespace reconstructed\n";

            std::ofstream cpp(outDir / L"src" / L"main.cpp");
            cpp << "#include \"pe_reconstructed.hpp\"\n";
            cpp << "#include <windows.h>\n#include <iostream>\n\n";
            cpp << "namespace reconstructed {\n\n";
            cpp << "void entry_point() {\n";
            cpp << std::format("    // Disassembled {} instructions from {}\n", instructions.size(), FsEngine::wideToUtf8(peFile.filename().wstring()));
            cpp << "    std::cout << \"Reconstructed binary: " << escapeCString(projName) << "\\n\";\n";
            cpp << "    std::cout << \"Imported symbols: \" << kImports.size() << \"\\n\";\n";
            cpp << "    return;\n\n";

            for (const auto& insn : instructions) {
                if (options.generateLabels && labelTargets.contains(insn.address)) {
                    cpp << std::format("loc_{:X}:\n", insn.address);
                }
                std::string comment;
                if (options.includeAddresses) comment += std::format("0x{:X} ", insn.address);
                if (options.includeHexBytes) comment += std::format("[{}] ", insn.bytesHex);
                cpp << std::format("    // {}{} {}\n", comment, insn.mnemonic, insn.opStr);
            }

            cpp << "}\n\n} // namespace reconstructed\n\n";
            cpp << "int main() {\n";
            cpp << "    reconstructed::entry_point();\n";
            cpp << "    return 0;\n";
            cpp << "}\n";
        } else if (options.format == DisasmProjectFormat::MasmProject) {
            std::ofstream cmake(outDir / L"CMakeLists.txt");
            cmake << "cmake_minimum_required(VERSION 3.20)\n";
            cmake << std::format("project({}_MASM LANGUAGES ASM_MASM)\n\n", projName);
            cmake << std::format("add_executable({} src/main.asm)\n", projName);
            cmake << std::format("target_link_libraries({} PRIVATE kernel32 user32)\n", projName);

            std::ofstream bat(outDir / L"build.bat");
            bat << "@echo off\r\n";
            if (pe.is64) {
                bat << "ml64.exe /c /Fo main.obj src\\main.asm\r\n";
                bat << std::format("link.exe main.obj /SUBSYSTEM:CONSOLE /ENTRY:main /OUT:{}.exe kernel32.lib user32.lib\r\n", projName);
            } else {
                bat << "ml.exe /c /coff /Fo main.obj src\\main.asm\r\n";
                bat << std::format("link.exe main.obj /SUBSYSTEM:CONSOLE /ENTRY:_main /OUT:{}.exe kernel32.lib user32.lib\r\n", projName);
            }
            bat << "pause\r\n";

            std::ofstream inc(outDir / L"src" / L"imports.inc");
            inc << "; Extracted PE Import Table\n";
            std::unordered_set<std::string> declared;
            for (const auto& imp : pe.imports) {
                inc << std::format("; --- {} ---\n", imp.dllName);
                for (const auto& fn : imp.functions) {
                    std::string sym = sanitizeIdent(fn);
                    if (!declared.contains(sym)) {
                        declared.insert(sym);
                        inc << std::format("; EXTERN {} : PROC\n", sym);
                    }
                }
            }

            std::ofstream asmFile(outDir / L"src" / L"main.asm");
            if (!pe.is64) {
                asmFile << ".686\n.model flat, stdcall\n.stack 4096\n";
            }
            asmFile << "EXTERN ExitProcess : PROC\n";
            asmFile << "INCLUDE src\\imports.inc\n\n";

            if (options.extractStrings && !pe.strings.empty()) {
                asmFile << ".DATA\n";
                for (size_t idx = 0; idx < pe.strings.size(); ++idx) {
                    asmFile << std::format("    str_{:X} DB \"{}\", 0\n", pe.strings[idx].first, escapeCString(pe.strings[idx].second));
                }
                asmFile << "\n";
            }

            asmFile << ".CODE\n";
            asmFile << "main PROC\n";
            asmFile << "    sub rsp, 28h\n";
            asmFile << "    xor ecx, ecx\n";
            asmFile << "    call ExitProcess\n";
            asmFile << "main ENDP\n\n";

            asmFile << "disassembled_text PROC\n";
            for (const auto& insn : instructions) {
                if (options.generateLabels && labelTargets.contains(insn.address)) {
                    asmFile << std::format("loc_{:X}:\n", insn.address);
                }
                std::string meta;
                if (options.includeAddresses) meta += std::format("0x{:X} ", insn.address);
                if (options.includeHexBytes) meta += std::format("[{}]", insn.bytesHex);
                asmFile << std::format("    ; {} {}    ; {}\n", insn.mnemonic, insn.opStr, meta);
            }
            asmFile << "    ret\n";
            asmFile << "disassembled_text ENDP\n";
            asmFile << "END\n";
        } else {
            std::ofstream bat(outDir / L"build.bat");
            bat << "@echo off\r\n";
            bat << std::format("nasm -f {} src\\main.asm -o main.obj\r\n", pe.is64 ? "win64" : "win32");
            bat << std::format("link.exe main.obj /SUBSYSTEM:CONSOLE /ENTRY:main /OUT:{}.exe kernel32.lib user32.lib\r\n", projName);
            bat << "pause\r\n";

            std::ofstream makefile(outDir / L"Makefile");
            makefile << "all:\n";
            makefile << std::format("\tnasm -f {} src/main.asm -o main.obj\n", pe.is64 ? "win64" : "win32");
            makefile << std::format("\tlink.exe main.obj /SUBSYSTEM:CONSOLE /ENTRY:main /OUT:{}.exe kernel32.lib user32.lib\n", projName);

            std::ofstream asmFile(outDir / L"src" / L"main.asm");
            asmFile << (pe.is64 ? "BITS 64\n" : "BITS 32\n");
            asmFile << "DEFAULT REL\n\n";
            asmFile << "EXTERN ExitProcess\n";
            asmFile << "GLOBAL main\n\n";

            if (options.extractStrings && !pe.strings.empty()) {
                asmFile << "SECTION .rdata\n";
                for (const auto& [va, str] : pe.strings) {
                    asmFile << std::format("    str_{:X}: db \"{}\", 0\n", va, escapeCString(str));
                }
                asmFile << "\n";
            }

            asmFile << "SECTION .text\n";
            asmFile << "main:\n";
            asmFile << "    sub rsp, 28h\n";
            asmFile << "    xor ecx, ecx\n";
            asmFile << "    call ExitProcess\n\n";

            asmFile << "disassembled_code:\n";
            for (const auto& insn : instructions) {
                if (options.generateLabels && labelTargets.contains(insn.address)) {
                    asmFile << std::format("loc_{:X}:\n", insn.address);
                }
                std::string meta;
                if (options.includeAddresses) meta += std::format("0x{:X} ", insn.address);
                if (options.includeHexBytes) meta += std::format("[{}]", insn.bytesHex);
                asmFile << std::format("    ; {} {}    ; {}\n", insn.mnemonic, insn.opStr, meta);
            }
            asmFile << "    ret\n";
        }

        res.success = true;
        res.generatedProjectDir = outDir;
        res.instructionCount = instructions.size();
        res.importsCount = totalImports;
        res.stringsCount = pe.strings.size();
        res.statusMessage = "Проект успешно сгенерирован и готов к сборке!";

        {
            std::lock_guard lock(disasmMutex_);
            disasmResult_ = std::move(res);
        }
        disassembling_.store(false);
    });
}