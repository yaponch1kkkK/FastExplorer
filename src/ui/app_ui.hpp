#pragma once

#include "core/fs_engine.hpp"
#include "core/dev_tools.hpp"
#include "core/ntfs_recovery.hpp"
#include "preview/preview_engine.hpp"
#include <filesystem>
#include <string>
#include <vector>

namespace fs = std::filesystem;

struct ExplorerPane {
    fs::path currentDir;
    std::vector<fs::path> backHistory;
    std::vector<fs::path> forwardHistory;
    std::vector<FileEntry> entries;
    std::vector<fs::path> selectedPaths;
    GitState gitState;
    std::vector<ProjectCommand> projectCommands;
    char pathBuffer[1024]{};
    char filterBuffer[256]{};
};

class AppUI {
public:
    AppUI(FsEngine& fsEngine, DevToolsEngine& devTools, PreviewEngine& previewEngine);
    void render();

private:
    void navigateTo(ExplorerPane& pane, const fs::path& newPath, bool recordHistory = true);
    void refreshPane(ExplorerPane& pane);
    void renderPane(ExplorerPane& pane, const char* id, bool isLeft);
    void renderRunnerConsole();
    void renderFileShelf();
    void renderBatchRenameWindow();
    void renderDeepSearchWindow();
    void renderArtifactsWindow();
    void renderDuplicatesWindow();
    void renderNewItemWindow();
    void renderFileLockWindow();
    void renderPortKillerWindow();
    void renderGrepWindow();
    void renderDiffWindow();
    void renderPathInspectorWindow();
    void renderDisasmWindow();
    void renderGitWindow();
    void renderPermissionsWindow();
    void renderWinRarWindow();
    void renderSingleRenameWindow();
    void renderRecoveryWindow();
    void openDisasmForFile(const fs::path& targetPe);

    FsEngine& fs_;
    DevToolsEngine& dev_;
    PreviewEngine& preview_;
    NtfsRecoveryEngine recovery_;

    std::vector<DriveInfo> drives_;
    ExplorerPane leftPane_;
    ExplorerPane rightPane_;
    bool activeLeftPane_ = true;

    bool showHiddenFiles_ = false;
    bool showFileExtensions_ = true;
    bool dualPaneMode_ = false;
    bool showQuickLook_ = true;
    bool widePreview_ = false;
    bool showFileShelf_ = false;
    bool showRunnerConsole_ = false;

    std::vector<fs::path> fileShelf_;
    std::vector<fs::path> clipboardPaths_;
    bool clipboardCut_ = false;

    bool showSingleRenameWindow_ = false;
    fs::path singleRenameTarget_;
    char singleRenameBuf_[256]{};

    bool showRenameWindow_ = false;
    char renameFind_[128]{};
    char renameReplace_[128]{};
    char renamePrefix_[128]{};
    int renameStartNum_ = 1;

    bool showSearchWindow_ = false;
    char deepSearchQuery_[256]{};

    bool showArtifactsWindow_ = false;
    std::vector<ArtifactEntry> artifacts_;

    bool showDuplicatesWindow_ = false;
    std::vector<DuplicateGroup> duplicates_;

    bool showNewItemWindow_ = false;
    int newItemType_ = 0;
    char newItemName_[256]{};

    bool showLockWindow_ = false;
    fs::path lockTargetFile_;
    std::vector<LockingProcessInfo> lockingProcesses_;

    bool showPortKillerWindow_ = false;
    std::vector<PortBindingInfo> activePorts_;
    char portFilter_[32]{};

    bool showGrepWindow_ = false;
    char grepQuery_[256]{};
    bool grepCaseSensitive_ = false;

    bool showDiffWindow_ = false;
    fs::path diffLeftPath_;
    fs::path diffRightPath_;
    std::vector<DiffLine> diffLines_;

    bool showPathWindow_ = false;
    std::vector<PathVarEntry> envPaths_;
    std::string pathSaveStatus_;

    bool showDisasmWindow_ = false;
    fs::path disasmTargetPe_;
    char disasmInputPath_[1024]{};
    char disasmOutDir_[1024]{};
    int disasmFormatIdx_ = 0;
    bool disasmIncludeAddr_ = true;
    bool disasmIncludeBytes_ = true;
    bool disasmExtractStrings_ = true;
    bool disasmGenerateLabels_ = true;
    bool disasmNoLimit_ = false;
    int disasmMaxInsns_ = 100000;

    bool showGitWindow_ = false;
    char gitCommitMsg_[512]{};
    std::string gitStatusText_;
    std::string gitActionLog_;
    std::string gitDiffText_;
    std::vector<GitCommitEntry> gitLogEntries_;
    bool gitLastOk_ = true;

    bool showPermissionsWindow_ = false;
    fs::path permTargetPath_;
    std::vector<FileAclEntry> permEntries_;
    char permAccountBuf_[128] = "Users";
    int permRightIdx_ = 0;
    bool permRecursive_ = false;
    std::string permLog_;
    bool permLastOk_ = true;

    bool showWinRarWindow_ = false;
    std::vector<fs::path> rarTargetItems_;
    char rarArchivePathBuf_[1024]{};
    int rarFormatIdx_ = 0;
    int rarCompLevel_ = 3;
    char rarPasswordBuf_[128]{};
    bool rarDeleteAfter_ = false;
    std::string rarLog_;
    bool rarLastOk_ = true;

    bool showRecoveryWindow_ = false;
    int recoveryDriveIdx_ = 0;
    char recoveryFilterBuf_[128]{};
    char recoveryOutDirBuf_[512] = "D:\\RecoveredFiles";
    std::string recoveryLog_;
    bool recoveryLastOk_ = true;
    std::vector<DeletedFileEntry> recoveryItems_;
};
