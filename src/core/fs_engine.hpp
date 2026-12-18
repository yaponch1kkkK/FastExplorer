#pragma once

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <stop_token>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace fs = std::filesystem;

struct DriveInfo {
    std::string letter;
    std::string label;
    fs::path rootPath;
    uint64_t freeBytes = 0;
    uint64_t totalBytes = 0;
};

struct FileEntry {
    std::string name;
    std::string stem;
    std::string extension;
    fs::path fullPath;
    std::wstring nameLowerW;
    bool isDirectory = false;
    bool isHidden = false;
    uint64_t size = 0;
    bool sizeCalculated = false;
    std::string lastWriteTime;
};

struct GitState {
    bool isRepo = false;
    fs::path repoRoot;
    std::string branch;
    std::vector<std::string> allBranches;
    std::unordered_map<std::wstring, std::string> fileStatuses;
};

struct GitCommitEntry {
    std::string hash;
    std::string author;
    std::string date;
    std::string message;
};

struct FileAclEntry {
    std::string account;
    std::string rights;
    bool inherited = false;
};

struct WinRarOptions {
    std::string format = "rar";
    int compressionLevel = 3;
    std::string password;
    bool deleteSourceAfter = false;
};

struct SearchResult {
    std::string name;
    fs::path fullPath;
    std::string fullPathUtf8;
    bool isDirectory = false;
};

struct ArtifactEntry {
    std::string name;
    std::string relativePath;
    fs::path fullPath;
    uint64_t size = 0;
};

struct DuplicateGroup {
    uint64_t fileSize = 0;
    std::string sha256;
    std::vector<fs::path> files;
};

class FsEngine {
public:
    FsEngine() = default;
    ~FsEngine();

    static std::wstring utf8ToWide(const std::string& utf8);
    static std::string wideToUtf8(const std::wstring& wide);
    static std::wstring toLowerWide(const std::wstring& input);
    static std::string computeSha256(const fs::path& filePath);

    std::vector<DriveInfo> getDrives();
    std::vector<FileEntry> listDirectory(const fs::path& dir, bool showHidden);

    GitState queryGitState(const fs::path& dir);
    bool switchGitBranch(const fs::path& repoDir, const std::string& branchName, std::string* outLog = nullptr);
    std::string gitGetStatusShort(const fs::path& repoDir);
    bool gitStageAll(const fs::path& repoDir, std::string& outLog);
    bool gitCommit(const fs::path& repoDir, const std::string& message, std::string& outLog);
    bool gitPush(const fs::path& repoDir, std::string& outLog);
    bool gitPull(const fs::path& repoDir, std::string& outLog);
    std::string gitGetDiff(const fs::path& repoDir, const fs::path& filePath = {});
    std::vector<GitCommitEntry> gitGetLog(const fs::path& repoDir, int count = 30);
    bool gitStageFile(const fs::path& repoDir, const fs::path& filePath, std::string& outLog);
    bool gitUnstageFile(const fs::path& repoDir, const fs::path& filePath, std::string& outLog);
    bool gitDiscardFile(const fs::path& repoDir, const fs::path& filePath, std::string& outLog);

    std::vector<FileAclEntry> getFilePermissions(const fs::path& target);
    bool grantFilePermission(const fs::path& target, const std::string& account, const std::string& rights, bool recursive, std::string& outLog);
    bool denyFilePermission(const fs::path& target, const std::string& account, const std::string& rights, bool recursive, std::string& outLog);
    bool removeFilePermission(const fs::path& target, const std::string& account, bool recursive, std::string& outLog);
    bool setPermissionsInheritance(const fs::path& target, bool enable, bool recursive, std::string& outLog);
    bool resetFilePermissions(const fs::path& target, bool recursive, std::string& outLog);

    std::wstring findWinRarExe(bool consoleRar = false);
    bool winRarCompress(const std::vector<fs::path>& items, const fs::path& archivePath, const WinRarOptions& opts, std::string& outLog);
    bool winRarExtract(const fs::path& archivePath, const fs::path& destDir, const std::string& password, std::string& outLog);
    bool winRarOpen(const fs::path& archivePath);

    void requestFolderSizesAsync(const fs::path& dir);
    uint64_t getCachedFolderSize(const fs::path& dir, bool& ready);

    void openTerminalAt(const fs::path& dir);
    void openGitBashAt(const fs::path& dir);
    void openInVsCode(const fs::path& path);

    void copyToClipboard(const std::string& text);
    void copyFileContentToClipboard(const fs::path& filePath);
    void copyItems(const std::vector<fs::path>& items, const fs::path& destDir);
    void moveItems(const std::vector<fs::path>& items, const fs::path& destDir);
    bool renameSingle(const fs::path& path, const std::string& newName);
    void deleteToRecycleBin(const std::vector<fs::path>& paths);
    void deletePaths(const std::vector<fs::path>& paths);

    bool createNewFile(const fs::path& dir, const std::string& name, const std::string& content = "");
    bool createNewFolder(const fs::path& dir, const std::string& name);
    void batchRename(const std::vector<fs::path>& items, const std::string& findStr,
                     const std::string& replaceStr, const std::string& prefix, int startNum);

    void startDeepSearch(const fs::path& root, const std::string& query, bool showHidden);
    void stopDeepSearch();
    bool isSearching() const { return searching_.load(); }
    size_t getScannedCount() const { return scannedCount_.load(); }
    std::vector<SearchResult> getSearchResults();

    std::vector<ArtifactEntry> scanBuildArtifacts(const fs::path& root);
    std::vector<DuplicateGroup> findDuplicates(const fs::path& root);

private:
    std::jthread folderSizeWorker_;
    std::mutex sizeCacheMutex_;
    std::unordered_map<std::wstring, uint64_t> folderSizeCache_;

    std::jthread searchWorker_;
    std::mutex searchMutex_;
    std::vector<SearchResult> searchResults_;
    std::atomic<bool> searching_{false};
    std::atomic<size_t> scannedCount_{0};
};