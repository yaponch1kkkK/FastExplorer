#pragma once

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

struct LockingProcessInfo {
    uint32_t pid = 0;
    std::string appName;
    std::string exePath;
};

struct PortBindingInfo {
    uint16_t port = 0;
    std::string state;
    uint32_t pid = 0;
    std::string processName;
    std::string exePath;
};

struct DiffLine {
    enum class Op { Equal, Add, Remove };
    Op op = Op::Equal;
    int leftLine = 0;
    int rightLine = 0;
    std::string text;
};

struct GrepMatch {
    fs::path filePath;
    std::string relPath;
    int lineNumber = 0;
    std::string linePreview;
};

struct ProjectCommand {
    std::string label;
    std::string command;
};

struct PathVarEntry {
    std::string rawValue;
    std::string expandedValue;
    bool isSystem = false;
    bool exists = false;
    bool isDuplicate = false;
};

enum class DisasmProjectFormat {
    CppCMake = 0,
    MasmProject = 1,
    NasmProject = 2
};

struct DisasmOptions {
    DisasmProjectFormat format = DisasmProjectFormat::CppCMake;
    fs::path outputDir;
    bool includeAddresses = true;
    bool includeHexBytes = true;
    bool extractStrings = true;
    bool generateLabels = true;
    size_t maxInstructions = 100000;
};

struct DisasmResult {
    bool success = false;
    std::string statusMessage;
    fs::path generatedProjectDir;
    std::string architecture;
    size_t instructionCount = 0;
    size_t importsCount = 0;
    size_t stringsCount = 0;
};

class DevToolsEngine {
public:
    DevToolsEngine();
    ~DevToolsEngine();

    std::vector<LockingProcessInfo> getLockingProcesses(const fs::path& filePath);
    bool killProcessByPid(uint32_t pid);

    std::vector<PortBindingInfo> getActiveTcpPorts();

    std::vector<DiffLine> computeDiff(const fs::path& leftFile, const fs::path& rightFile);

    void startGrep(const fs::path& root, const std::string& query, bool caseSensitive);
    void stopGrep();
    std::vector<GrepMatch> getGrepResults();
    bool isGrepping() const { return grepping_.load(); }
    size_t getGrepFilesScanned() const { return grepScannedFiles_.load(); }

    std::vector<ProjectCommand> detectProjectCommands(const fs::path& dir);
    void runProjectCommand(const fs::path& workDir, const std::string& command);
    void stopProjectCommand();
    bool isCommandRunning() const { return cmdRunning_.load(); }
    std::vector<std::string> getCommandOutput();
    void clearCommandOutput();

    std::vector<PathVarEntry> loadEnvironmentPaths();
    bool saveEnvironmentPaths(const std::vector<PathVarEntry>& entries);

    void startDisassembly(const fs::path& peFile, const DisasmOptions& options);
    void stopDisassembly();
    bool isDisassembling() const { return disassembling_.load(); }
    size_t getDisasmProgress() const { return disasmProgress_.load(); }
    DisasmResult getDisasmResult();

private:
    std::jthread grepWorker_;
    std::mutex grepMutex_;
    std::vector<GrepMatch> grepResults_;
    std::atomic<bool> grepping_{false};
    std::atomic<size_t> grepScannedFiles_{0};

    std::jthread runnerWorker_;
    std::mutex runnerMutex_;
    std::vector<std::string> runnerLines_;
    std::atomic<bool> cmdRunning_{false};
    uint32_t activeCmdPid_ = 0;

    std::jthread disasmWorker_;
    std::mutex disasmMutex_;
    DisasmResult disasmResult_;
    std::atomic<bool> disassembling_{false};
    std::atomic<size_t> disasmProgress_{0};
};