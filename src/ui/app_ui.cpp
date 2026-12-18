#include "ui/app_ui.hpp"
#include <windows.h>
#include <commdlg.h>
#include <shlobj.h>
#include <imgui.h>
#include <stb_image.h>
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <format>
#include <thread>

#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")

namespace {

std::string formatSize(uint64_t bytes) {
    if (bytes < 1024) return std::format("{} Б", bytes);
    if (bytes < 1024 * 1024) return std::format("{:.1f} КБ", bytes / 1024.0);
    if (bytes < 1024ULL * 1024 * 1024) return std::format("{:.1f} МБ", bytes / (1024.0 * 1024.0));
    return std::format("{:.2f} ГБ", bytes / (1024.0 * 1024.0 * 1024.0));
}

std::string escapeCppPath(const std::string& path) {
    std::string out;
    out.reserve(path.size() + 16);
    for (char c : path) {
        if (c == '\\') out += "\\\\";
        else out += c;
    }
    return out;
}

bool isExecutablePe(const fs::path& p) {
    std::string ext = FsEngine::wideToUtf8(FsEngine::toLowerWide(p.extension().wstring()));
    return ext == ".exe" || ext == ".dll" || ext == ".sys" || ext == ".ocx";
}

bool isArchiveFile(const fs::path& p) {
    std::string ext = FsEngine::wideToUtf8(FsEngine::toLowerWide(p.extension().wstring()));
    return ext == ".rar" || ext == ".zip" || ext == ".7z" || ext == ".tar" || ext == ".gz" || ext == ".iso";
}

std::wstring pickExecutableFileDialog(HWND owner = nullptr) {
    wchar_t fileBuf[MAX_PATH * 2]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = L"Исполняемые файлы (*.exe;*.dll;*.sys;*.ocx)\0*.exe;*.dll;*.sys;*.ocx\0Все файлы (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH * 2;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetOpenFileNameW(&ofn)) {
        return fileBuf;
    }
    return {};
}

std::wstring pickFolderDialog(HWND owner = nullptr, const wchar_t* title = L"Выберите папку сохранения проекта") {
    BROWSEINFOW bi{};
    bi.hwndOwner = owner;
    bi.lpszTitle = title;
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_USENEWUI;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return {};

    wchar_t pathBuf[MAX_PATH * 2]{};
    std::wstring result;
    if (SHGetPathFromIDListW(pidl, pathBuf)) {
        result = pathBuf;
    }
    CoTaskMemFree(pidl);
    return result;
}

struct SecretPopupData {
    std::vector<uint8_t> bgra;
    int width = 0;
    int height = 0;
    HFONT font = nullptr;
};

LRESULT CALLBACK SecretPopupWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* data = reinterpret_cast<SecretPopupData*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            data = reinterpret_cast<SecretPopupData*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(data));
            data->font = CreateFontW(
                44, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI"
            );
            return 0;
        }
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            if (data && !data->bgra.empty()) {
                RECT rc{};
                GetClientRect(hwnd, &rc);

                BITMAPINFO bmi{};
                bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                bmi.bmiHeader.biWidth = data->width;
                bmi.bmiHeader.biHeight = -data->height;
                bmi.bmiHeader.biPlanes = 1;
                bmi.bmiHeader.biBitCount = 32;
                bmi.bmiHeader.biCompression = BI_RGB;

                StretchDIBits(
                    hdc, 0, 0, rc.right, rc.bottom,
                    0, 0, data->width, data->height,
                    data->bgra.data(), &bmi, DIB_RGB_COLORS, SRCCOPY
                );

                RECT banner{0, rc.bottom - 76, rc.right, rc.bottom};
                HBRUSH bgBrush = CreateSolidBrush(RGB(18, 18, 22));
                FillRect(hdc, &banner, bgBrush);
                DeleteObject(bgBrush);

                SetBkMode(hdc, TRANSPARENT);
                SetTextColor(hdc, RGB(255, 215, 70));
                HFONT oldFont = data->font ? static_cast<HFONT>(SelectObject(hdc, data->font)) : nullptr;
                DrawTextW(hdc, L"Лучший препод", -1, &banner, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                if (oldFont) SelectObject(hdc, oldFont);
            }
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_LBUTTONDOWN:
        case WM_RBUTTONDOWN:
            DestroyWindow(hwnd);
            return 0;
        case WM_KEYDOWN:
            if (wParam == VK_ESCAPE || wParam == VK_SPACE || wParam == VK_RETURN) {
                DestroyWindow(hwnd);
            }
            return 0;
        case WM_DESTROY:
            if (data && data->font) DeleteObject(data->font);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void showSecretPropertiesPopup() {
    std::thread([]() {
        wchar_t exePath[MAX_PATH]{};
        GetModuleFileNameW(nullptr, exePath, MAX_PATH);
        fs::path exeDir = fs::path(exePath).parent_path();

        fs::path candidates[] = {
            exeDir / L"assets" / L"props.png",
            exeDir / L"src" / L"assets" / L"props.png",
            exeDir.parent_path() / L"src" / L"assets" / L"props.png",
            exeDir.parent_path().parent_path() / L"src" / L"assets" / L"props.png",
            fs::current_path() / L"src" / L"assets" / L"props.png",
            L"D:\\FastExplorer\\src\\assets\\props.png"
        };

        fs::path imgPath;
        std::error_code ec;
        for (const auto& c : candidates) {
            if (fs::exists(c, ec)) {
                imgPath = c;
                break;
            }
        }

        if (imgPath.empty()) {
            MessageBoxW(nullptr, L"Файл src\\assets\\props.png не найден.", L"Свойства", MB_OK | MB_ICONINFORMATION | MB_TOPMOST);
            return;
        }

        int w = 0, h = 0, ch = 0;
        FILE* f = _wfopen(imgPath.c_str(), L"rb");
        if (!f) {
            MessageBoxW(nullptr, L"Не удалось открыть src\\assets\\props.png.", L"Свойства", MB_OK | MB_ICONERROR | MB_TOPMOST);
            return;
        }
        unsigned char* rgba = stbi_load_from_file(f, &w, &h, &ch, 4);
        fclose(f);
        if (!rgba || w <= 0 || h <= 0) {
            if (rgba) stbi_image_free(rgba);
            return;
        }

        SecretPopupData data;
        data.width = w;
        data.height = h;
        data.bgra.resize(static_cast<size_t>(w) * h * 4);
        for (size_t i = 0; i < data.bgra.size(); i += 4) {
            data.bgra[i + 0] = rgba[i + 2];
            data.bgra[i + 1] = rgba[i + 1];
            data.bgra[i + 2] = rgba[i + 0];
            data.bgra[i + 3] = rgba[i + 3];
        }
        stbi_image_free(rgba);

        HINSTANCE hInst = GetModuleHandleW(nullptr);
        const wchar_t* clsName = L"FastExplorerPropsPopup";
        WNDCLASSW wc{};
        wc.lpfnWndProc = SecretPopupWndProc;
        wc.hInstance = hInst;
        wc.lpszClassName = clsName;
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        RegisterClassW(&wc);

        int maxW = std::min(GetSystemMetrics(SM_CXSCREEN) - 120, 640);
        int maxH = std::min(GetSystemMetrics(SM_CYSCREEN) - 120, 640);
        double scale = std::min(static_cast<double>(maxW) / w, static_cast<double>(maxH) / h);
        if (scale > 1.0) scale = 1.0;

        int winW = static_cast<int>(w * scale);
        int winH = static_cast<int>(h * scale);
        int posX = (GetSystemMetrics(SM_CXSCREEN) - winW) / 2;
        int posY = (GetSystemMetrics(SM_CYSCREEN) - winH) / 2;

        HWND hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            clsName, L"Свойства",
            WS_POPUP | WS_VISIBLE,
            posX, posY, winW, winH,
            nullptr, nullptr, hInst, &data
        );
        if (!hwnd) return;

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }).detach();
}

}

AppUI::AppUI(FsEngine& fsEngine, DevToolsEngine& devTools, PreviewEngine& previewEngine)
    : fs_(fsEngine), dev_(devTools), preview_(previewEngine) {
    drives_ = fs_.getDrives();
    fs::path startDir = drives_.empty() ? fs::path(L"C:\\") : drives_.front().rootPath;
    navigateTo(leftPane_, startDir, false);
    navigateTo(rightPane_, startDir, false);
}

void AppUI::openDisasmForFile(const fs::path& targetPe) {
    disasmTargetPe_ = targetPe;
    std::string inUtf8 = FsEngine::wideToUtf8(targetPe.wstring());
    strncpy_s(disasmInputPath_, inUtf8.c_str(), sizeof(disasmInputPath_) - 1);

    fs::path defaultOut = targetPe.parent_path() / (targetPe.stem().wstring() + L"_disasm_project");
    std::string outUtf8 = FsEngine::wideToUtf8(defaultOut.wstring());
    strncpy_s(disasmOutDir_, outUtf8.c_str(), sizeof(disasmOutDir_) - 1);

    showDisasmWindow_ = true;
}

void AppUI::navigateTo(ExplorerPane& pane, const fs::path& newPath, bool recordHistory) {
    std::error_code ec;
    if (!fs::exists(newPath, ec) || !fs::is_directory(newPath, ec)) return;

    if (recordHistory && !pane.currentDir.empty() && pane.currentDir != newPath) {
        pane.backHistory.push_back(pane.currentDir);
        pane.forwardHistory.clear();
    }

    pane.currentDir = fs::canonical(newPath, ec);
    if (ec) pane.currentDir = newPath;

    std::string pathStr = FsEngine::wideToUtf8(pane.currentDir.wstring());
    strncpy_s(pane.pathBuffer, pathStr.c_str(), sizeof(pane.pathBuffer) - 1);
    pane.selectedPaths.clear();
    refreshPane(pane);
    fs_.requestFolderSizesAsync(pane.currentDir);
}

void AppUI::refreshPane(ExplorerPane& pane) {
    pane.entries = fs_.listDirectory(pane.currentDir, showHiddenFiles_);
    pane.gitState = fs_.queryGitState(pane.currentDir);
    pane.projectCommands = dev_.detectProjectCommands(pane.currentDir);
}

void AppUI::render() {
    ImGuiViewport* viewport = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(viewport->WorkPos);
    ImGui::SetNextWindowSize(viewport->WorkSize);

    ImGuiWindowFlags flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                             ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse |
                             ImGuiWindowFlags_MenuBar | ImGuiWindowFlags_NoBringToFrontOnFocus;

    ImGui::Begin("MainExplorer", nullptr, flags);

    ExplorerPane& activePane = (dualPaneMode_ && !activeLeftPane_) ? rightPane_ : leftPane_;

    if (ImGui::BeginMenuBar()) {
        if (ImGui::BeginMenu("Диски")) {
            drives_ = fs_.getDrives();
            for (const auto& drv : drives_) {
                std::string label = drv.label.empty()
                    ? std::format("{}  (свободно {} из {})", drv.letter, formatSize(drv.freeBytes), formatSize(drv.totalBytes))
                    : std::format("{} [{}]  (свободно {} из {})", drv.letter, drv.label, formatSize(drv.freeBytes), formatSize(drv.totalBytes));
                if (ImGui::MenuItem(label.c_str())) {
                    navigateTo(activePane, drv.rootPath);
                }
            }
            ImGui::EndMenu();
        }

        if (ImGui::BeginMenu("Вид")) {
            if (ImGui::MenuItem("Показывать скрытые файлы", "Ctrl+H", &showHiddenFiles_)) {
                refreshPane(leftPane_);
                refreshPane(rightPane_);
            }
            if (ImGui::MenuItem("Показывать расширения файлов", nullptr, &showFileExtensions_)) {}
            ImGui::Separator();
            if (ImGui::MenuItem("Две панели", "F2", &dualPaneMode_)) {}
            if (ImGui::MenuItem("Панель предпросмотра", nullptr, &showQuickLook_)) {}
            if (showQuickLook_) {
                if (ImGui::MenuItem("Широкий режим предпросмотра", nullptr, &widePreview_)) {}
            }
            if (ImGui::MenuItem("Полка файлов", nullptr, &showFileShelf_)) {}
            if (ImGui::MenuItem("Консоль сборки (Runner)", nullptr, &showRunnerConsole_)) {}
            ImGui::Separator();
            if (ImGui::MenuItem("Свойства")) {
                showSecretPropertiesPopup();
            }
            ImGui::EndMenu();
        }

        if (ImGui::BeginMenu("Git")) {
            if (!activePane.gitState.isRepo) {
                ImGui::TextDisabled("Текущая папка не является Git-репозиторием");
            } else {
                ImGui::TextDisabled("Ветка: %s", activePane.gitState.branch.c_str());
                ImGui::Separator();

                if (ImGui::BeginMenu("Сменить ветку")) {
                    for (const auto& br : activePane.gitState.allBranches) {
                        bool isCurrent = (br == activePane.gitState.branch);
                        if (ImGui::MenuItem(br.c_str(), nullptr, isCurrent)) {
                            if (!isCurrent) {
                                gitLastOk_ = fs_.switchGitBranch(activePane.gitState.repoRoot, br, &gitActionLog_);
                                refreshPane(activePane);
                                gitStatusText_ = fs_.gitGetStatusShort(activePane.gitState.repoRoot);
                            }
                        }
                    }
                    ImGui::EndMenu();
                }

                if (ImGui::MenuItem("Окно Git (Commit / Push / Pull)...")) {
                    gitStatusText_ = fs_.gitGetStatusShort(activePane.gitState.repoRoot);
                    showGitWindow_ = true;
                }
                ImGui::Separator();
                if (ImGui::MenuItem("Pull (скачать изменения)")) {
                    gitLastOk_ = fs_.gitPull(activePane.gitState.repoRoot, gitActionLog_);
                    refreshPane(activePane);
                    gitStatusText_ = fs_.gitGetStatusShort(activePane.gitState.repoRoot);
                    showGitWindow_ = true;
                }
                if (ImGui::MenuItem("Push (отправить коммиты)")) {
                    gitLastOk_ = fs_.gitPush(activePane.gitState.repoRoot, gitActionLog_);
                    gitStatusText_ = fs_.gitGetStatusShort(activePane.gitState.repoRoot);
                    showGitWindow_ = true;
                }
                ImGui::Separator();
                if (ImGui::MenuItem("Открыть Git Bash здесь")) {
                    fs_.openGitBashAt(activePane.gitState.repoRoot);
                }
            }
            ImGui::EndMenu();
        }

        if (ImGui::BeginMenu("Dev-инструменты")) {
            if (ImGui::MenuItem("Дизассемблер PE -> Готовый проект")) {
                if (!activePane.selectedPaths.empty() && isExecutablePe(activePane.selectedPaths[0])) {
                    openDisasmForFile(activePane.selectedPaths[0]);
                } else {
                    showDisasmWindow_ = true;
                }
            }
            if (ImGui::MenuItem("Поиск по коду (Grep)", "Ctrl+Shift+F")) {
                showGrepWindow_ = true;
            }
            if (ImGui::MenuItem("Инспектор занятых портов (Port Killer)")) {
                activePorts_ = dev_.getActiveTcpPorts();
                showPortKillerWindow_ = true;
            }
            if (ImGui::MenuItem("Менеджер переменной PATH")) {
                envPaths_ = dev_.loadEnvironmentPaths();
                pathSaveStatus_.clear();
                showPathWindow_ = true;
            }
            if (ImGui::MenuItem("Сравнить два выбранных файла (Diff)")) {
                std::error_code ec;
                if (activePane.selectedPaths.size() >= 2 &&
                    !fs::is_directory(activePane.selectedPaths[0], ec) &&
                    !fs::is_directory(activePane.selectedPaths[1], ec)) {
                    diffLeftPath_ = activePane.selectedPaths[0];
                    diffRightPath_ = activePane.selectedPaths[1];
                    diffLines_ = dev_.computeDiff(diffLeftPath_, diffRightPath_);
                    showDiffWindow_ = true;
                } else if (dualPaneMode_ && !leftPane_.selectedPaths.empty() && !rightPane_.selectedPaths.empty()) {
                    diffLeftPath_ = leftPane_.selectedPaths[0];
                    diffRightPath_ = rightPane_.selectedPaths[0];
                    diffLines_ = dev_.computeDiff(diffLeftPath_, diffRightPath_);
                    showDiffWindow_ = true;
                }
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Создать файл или шаблон (CMake, .gitignore, C++)")) {
                newItemType_ = 0;
                newItemName_[0] = '\0';
                showNewItemWindow_ = true;
            }
            if (ImGui::MenuItem("Найти дубликаты файлов (по SHA-256)")) {
                duplicates_ = fs_.findDuplicates(activePane.currentDir);
                showDuplicatesWindow_ = true;
            }
            if (ImGui::MenuItem("Очистка артефактов сборки (build, node_modules...)")) {
                artifacts_ = fs_.scanBuildArtifacts(activePane.currentDir);
                showArtifactsWindow_ = true;
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Глубокое восстановление NTFS ($MFT)...")) {
                showRecoveryWindow_ = true;
            }
            ImGui::EndMenu();
        }

        if (ImGui::MenuItem("Переименовать")) {
            showRenameWindow_ = true;
        }
        if (ImGui::MenuItem("Поиск файлов (Ctrl+F)")) {
            showSearchWindow_ = true;
        }
        ImGui::EndMenuBar();
    }

    if (ImGui::IsKeyPressed(ImGuiKey_F2) && !ImGui::GetIO().KeyShift) dualPaneMode_ = !dualPaneMode_;
    if (ImGui::GetIO().KeyCtrl && ImGui::GetIO().KeyShift && ImGui::IsKeyPressed(ImGuiKey_F)) showGrepWindow_ = true;
    else if (ImGui::GetIO().KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_F)) showSearchWindow_ = true;

    if (ImGui::GetIO().KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_H)) {
        showHiddenFiles_ = !showHiddenFiles_;
        refreshPane(leftPane_);
        refreshPane(rightPane_);
    }

    if (!ImGui::GetIO().WantTextInput) {
        if (ImGui::GetIO().KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_C) && !activePane.selectedPaths.empty()) {
            clipboardPaths_ = activePane.selectedPaths;
            clipboardCut_ = false;
        }
        if (ImGui::GetIO().KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_X) && !activePane.selectedPaths.empty()) {
            clipboardPaths_ = activePane.selectedPaths;
            clipboardCut_ = true;
        }
        if (ImGui::GetIO().KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_V) && !clipboardPaths_.empty()) {
            if (clipboardCut_) {
                fs_.moveItems(clipboardPaths_, activePane.currentDir);
                clipboardPaths_.clear();
                clipboardCut_ = false;
            } else {
                fs_.copyItems(clipboardPaths_, activePane.currentDir);
            }
            refreshPane(activePane);
        }
        if (ImGui::GetIO().KeyShift && ImGui::IsKeyPressed(ImGuiKey_F2) && activePane.selectedPaths.size() == 1) {
            singleRenameTarget_ = activePane.selectedPaths[0];
            std::string nm = FsEngine::wideToUtf8(singleRenameTarget_.filename().wstring());
            strncpy_s(singleRenameBuf_, nm.c_str(), sizeof(singleRenameBuf_) - 1);
            showSingleRenameWindow_ = true;
        }
        if (ImGui::IsKeyPressed(ImGuiKey_Delete) && !activePane.selectedPaths.empty()) {
            if (ImGui::GetIO().KeyShift) fs_.deletePaths(activePane.selectedPaths);
            else fs_.deleteToRecycleBin(activePane.selectedPaths);
            activePane.selectedPaths.clear();
            refreshPane(activePane);
        }
    }

    float totalWidth = ImGui::GetContentRegionAvail().x;
    float totalHeight = ImGui::GetContentRegionAvail().y;
    float consoleHeight = showRunnerConsole_ ? 210.0f : 0.0f;
    float mainAreaHeight = std::max(200.0f, totalHeight - consoleHeight - (showRunnerConsole_ ? 8.0f : 0.0f));

    float shelfWidth = showFileShelf_ ? 240.0f : 0.0f;
    float previewRatio = widePreview_ ? 0.58f : 0.44f;
    float previewWidth = showQuickLook_ ? std::max(460.0f, totalWidth * previewRatio) : 0.0f;
    float spacing = (showFileShelf_ ? 8.0f : 0.0f) + (showQuickLook_ ? 8.0f : 0.0f);
    float panesWidth = std::max(360.0f, totalWidth - shelfWidth - previewWidth - spacing);

    ImGui::BeginChild("PanesArea", ImVec2(panesWidth, mainAreaHeight), false);
    if (dualPaneMode_) {
        float halfW = (panesWidth - 8.0f) * 0.5f;
        ImGui::BeginChild("LeftPaneBox", ImVec2(halfW, 0), true);
        renderPane(leftPane_, "Left", true);
        ImGui::EndChild();
        ImGui::SameLine();
        ImGui::BeginChild("RightPaneBox", ImVec2(halfW, 0), true);
        renderPane(rightPane_, "Right", false);
        ImGui::EndChild();
    } else {
        ImGui::BeginChild("SinglePaneBox", ImVec2(0, 0), true);
        renderPane(leftPane_, "Main", true);
        ImGui::EndChild();
    }
    ImGui::EndChild();

    if (showFileShelf_) {
        ImGui::SameLine();
        ImGui::BeginChild("ShelfArea", ImVec2(shelfWidth, mainAreaHeight), true);
        renderFileShelf();
        ImGui::EndChild();
    }

    if (showQuickLook_) {
        ImGui::SameLine();
        ImGui::BeginChild("PreviewArea", ImVec2(0, mainAreaHeight), true);
        preview_.render();
        ImGui::EndChild();
    }

    if (showRunnerConsole_) {
        ImGui::BeginChild("RunnerConsoleBox", ImVec2(0, 0), true);
        renderRunnerConsole();
        ImGui::EndChild();
    }

    ImGui::End();

    renderBatchRenameWindow();
    renderDeepSearchWindow();
    renderArtifactsWindow();
    renderDuplicatesWindow();
    renderNewItemWindow();
    renderFileLockWindow();
    renderPortKillerWindow();
    renderGrepWindow();
    renderDiffWindow();
    renderPathInspectorWindow();
    renderDisasmWindow();
    renderGitWindow();
    renderPermissionsWindow();
    renderWinRarWindow();
    renderSingleRenameWindow();
    renderRecoveryWindow();
}

void AppUI::renderRunnerConsole() {
    ImGui::TextColored(ImVec4(0.45f, 0.72f, 1.0f, 1.0f), "КОНСОЛЬ СБОРКИ");
    ImGui::SameLine();
    if (dev_.isCommandRunning()) {
        ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.30f, 1.0f), " [Выполняется...]");
        ImGui::SameLine();
        if (ImGui::SmallButton("Остановить")) {
            dev_.stopProjectCommand();
        }
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Очистить")) {
        dev_.clearCommandOutput();
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Скрыть")) {
        showRunnerConsole_ = false;
    }
    ImGui::Separator();

    ImGui::BeginChild("ConsoleLines", ImVec2(0, 0), false, ImGuiWindowFlags_HorizontalScrollbar);
    auto lines = dev_.getCommandOutput();
    for (const auto& l : lines) {
        if (l.find("error") != std::string::npos || l.find("ERROR") != std::string::npos || l.find("fatal") != std::string::npos) {
            ImGui::TextColored(ImVec4(0.96f, 0.38f, 0.38f, 1.0f), "%s", l.c_str());
        } else if (l.find("warning") != std::string::npos || l.find("WARNING") != std::string::npos) {
            ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.30f, 1.0f), "%s", l.c_str());
        } else {
            ImGui::TextUnformatted(l.c_str());
        }
    }
    if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 20.0f) {
        ImGui::SetScrollHereY(1.0f);
    }
    ImGui::EndChild();
}

void AppUI::renderPane(ExplorerPane& pane, const char* id, bool isLeft) {
    ImGui::PushID(id);

    if (ImGui::IsWindowHovered(ImGuiHoveredFlags_ChildWindows) && ImGui::IsMouseClicked(0)) {
        activeLeftPane_ = isLeft;
    }

    for (size_t i = 0; i < drives_.size(); ++i) {
        if (i > 0) ImGui::SameLine();
        bool isCurrentDrive = FsEngine::toLowerWide(pane.currentDir.root_name().wstring()) ==
                              FsEngine::toLowerWide(drives_[i].rootPath.root_name().wstring());
        if (isCurrentDrive) {
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.24f, 0.46f, 0.78f, 1.0f));
        }
        if (ImGui::SmallButton(drives_[i].letter.c_str())) {
            activeLeftPane_ = isLeft;
            navigateTo(pane, drives_[i].rootPath);
        }
        if (isCurrentDrive) {
            ImGui::PopStyleColor();
        }
    }

    ImGui::SameLine();
    ImGui::TextDisabled("|");
    ImGui::SameLine();
    if (ImGui::SmallButton(">_ CMD")) {
        fs_.openTerminalAt(pane.currentDir);
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Git Bash")) {
        fs_.openGitBashAt(pane.currentDir);
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("VS Code")) {
        fs_.openInVsCode(pane.currentDir);
    }

    if (pane.gitState.isRepo) {
        ImGui::SameLine();
        std::string branchBtnLabel = std::format("Git: {}##BranchBtn_{}", pane.gitState.branch, id);
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.12f, 0.42f, 0.24f, 1.0f));
        if (ImGui::SmallButton(branchBtnLabel.c_str())) {
            ImGui::OpenPopup("BranchSwitchPopup");
        }
        ImGui::PopStyleColor();

        if (ImGui::BeginPopup("BranchSwitchPopup")) {
            ImGui::TextDisabled("Переключить ветку:");
            ImGui::Separator();
            for (const auto& br : pane.gitState.allBranches) {
                bool isCurrent = (br == pane.gitState.branch);
                if (ImGui::MenuItem(br.c_str(), nullptr, isCurrent)) {
                    if (!isCurrent) {
                        gitLastOk_ = fs_.switchGitBranch(pane.gitState.repoRoot, br, &gitActionLog_);
                        refreshPane(pane);
                    }
                }
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Commit / Push / Pull...")) {
                activeLeftPane_ = isLeft;
                gitStatusText_ = fs_.gitGetStatusShort(pane.gitState.repoRoot);
                showGitWindow_ = true;
            }
            ImGui::EndPopup();
        }
    }

    if (!pane.projectCommands.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.18f, 0.36f, 0.28f, 1.0f));
        for (size_t c = 0; c < pane.projectCommands.size(); ++c) {
            if (c > 0) ImGui::SameLine();
            if (ImGui::SmallButton(pane.projectCommands[c].label.c_str())) {
                showRunnerConsole_ = true;
                dev_.runProjectCommand(pane.currentDir, pane.projectCommands[c].command);
            }
        }
        ImGui::PopStyleColor();
    }

    if (ImGui::Button(" < ") && !pane.backHistory.empty()) {
        fs::path prev = pane.backHistory.back();
        pane.backHistory.pop_back();
        pane.forwardHistory.push_back(pane.currentDir);
        navigateTo(pane, prev, false);
    }
    ImGui::SameLine();
    if (ImGui::Button(" > ") && !pane.forwardHistory.empty()) {
        fs::path next = pane.forwardHistory.back();
        pane.forwardHistory.pop_back();
        pane.backHistory.push_back(pane.currentDir);
        navigateTo(pane, next, false);
    }
    ImGui::SameLine();
    if (ImGui::Button(" Вверх ") && pane.currentDir.has_parent_path()) {
        navigateTo(pane, pane.currentDir.parent_path());
    }
    ImGui::SameLine();
    if (ImGui::Button(" Обновить ")) {
        refreshPane(pane);
        fs_.requestFolderSizesAsync(pane.currentDir);
    }

    ImGui::SameLine();
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - 180.0f);
    if (ImGui::InputText("##Path", pane.pathBuffer, sizeof(pane.pathBuffer), ImGuiInputTextFlags_EnterReturnsTrue)) {
        navigateTo(pane, fs::path(FsEngine::utf8ToWide(pane.pathBuffer)));
    }

    ImGui::SameLine();
    ImGui::SetNextItemWidth(170.0f);
    ImGui::InputTextWithHint("##Filter", "Фильтр в папке...", pane.filterBuffer, sizeof(pane.filterBuffer));

    std::wstring filterLowerW = FsEngine::toLowerWide(FsEngine::utf8ToWide(pane.filterBuffer));

    int colCount = showFileExtensions_ ? 3 : 4;
    if (ImGui::BeginTable("FileTable", colCount, ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV)) {
        ImGui::TableSetupColumn("Имя", ImGuiTableColumnFlags_WidthStretch);
        if (!showFileExtensions_) {
            ImGui::TableSetupColumn("Тип", ImGuiTableColumnFlags_WidthFixed, 75.0f);
        }
        ImGui::TableSetupColumn("Размер", ImGuiTableColumnFlags_WidthFixed, 100.0f);
        ImGui::TableSetupColumn("Изменён", ImGuiTableColumnFlags_WidthFixed, 140.0f);
        ImGui::TableHeadersRow();

        for (auto& entry : pane.entries) {
            if (!filterLowerW.empty()) {
                if (entry.nameLowerW.find(filterLowerW) == std::wstring::npos) continue;
            }

            if (entry.isDirectory && !entry.sizeCalculated) {
                bool ready = false;
                uint64_t cached = fs_.getCachedFolderSize(entry.fullPath, ready);
                if (ready) {
                    entry.size = cached;
                    entry.sizeCalculated = true;
                }
            }

            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);

            bool isSelected = std::find(pane.selectedPaths.begin(), pane.selectedPaths.end(), entry.fullPath) != pane.selectedPaths.end();

            std::string gitBadge;
            if (pane.gitState.isRepo) {
                std::wstring normKey = FsEngine::toLowerWide(entry.fullPath.lexically_normal().wstring());
                auto gitIt = pane.gitState.fileStatuses.find(normKey);
                if (gitIt != pane.gitState.fileStatuses.end()) {
                    gitBadge = std::format("[{}] ", gitIt->second);
                }
            }

            std::string displayName = (entry.isDirectory || showFileExtensions_) ? entry.name : entry.stem;
            std::string label = (entry.isDirectory ? "[Папка] " : "        ") + gitBadge + displayName;

            bool pushedColor = false;
            if (!gitBadge.empty()) {
                pushedColor = true;
                if (gitBadge == "[M] ") ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.95f, 0.78f, 0.30f, 1.0f));
                else if (gitBadge == "[?] " || gitBadge == "[A] ") ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.38f, 0.88f, 0.52f, 1.0f));
                else ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.95f, 0.42f, 0.42f, 1.0f));
            } else if (entry.isHidden) {
                pushedColor = true;
                ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.58f, 0.62f, 0.68f, 1.0f));
            }

            if (ImGui::Selectable(label.c_str(), isSelected, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick)) {
                activeLeftPane_ = isLeft;
                if (ImGui::GetIO().KeyCtrl) {
                    if (isSelected) {
                        std::erase(pane.selectedPaths, entry.fullPath);
                    } else {
                        pane.selectedPaths.push_back(entry.fullPath);
                    }
                } else {
                    pane.selectedPaths = {entry.fullPath};
                }

                if (!entry.isDirectory) {
                    preview_.requestPreview(entry.fullPath);
                }

                if (ImGui::IsMouseDoubleClicked(0)) {
                    if (entry.isDirectory) {
                        navigateTo(pane, entry.fullPath);
                        if (pushedColor) ImGui::PopStyleColor();
                        break;
                    } else if (isArchiveFile(entry.fullPath)) {
                        fs_.winRarOpen(entry.fullPath);
                    }
                }
            }

            if (pushedColor) {
                ImGui::PopStyleColor();
            }

            if (ImGui::BeginPopupContextItem()) {
                fs::path targetDir = entry.isDirectory ? entry.fullPath : pane.currentDir;

                if (ImGui::MenuItem("Открыть командную строку здесь (CMD)")) {
                    fs_.openTerminalAt(targetDir);
                }
                if (ImGui::MenuItem("Открыть Git Bash здесь")) {
                    fs_.openGitBashAt(targetDir);
                }
                if (ImGui::MenuItem("Открыть в VS Code")) {
                    fs_.openInVsCode(entry.fullPath);
                }
                if (ImGui::MenuItem("Права доступа (ACL)...")) {
                    permTargetPath_ = entry.fullPath;
                    permEntries_ = fs_.getFilePermissions(permTargetPath_);
                    permLog_.clear();
                    showPermissionsWindow_ = true;
                }
                if (ImGui::BeginMenu("WinRAR")) {
                    if (ImGui::MenuItem("Добавить в архив...")) {
                        rarTargetItems_ = pane.selectedPaths.empty() ? std::vector<fs::path>{entry.fullPath} : pane.selectedPaths;
                        fs::path defaultArc = entry.fullPath.parent_path() / (entry.fullPath.stem().wstring() + L".rar");
                        std::string s = FsEngine::wideToUtf8(defaultArc.wstring());
                        strncpy_s(rarArchivePathBuf_, s.c_str(), sizeof(rarArchivePathBuf_) - 1);
                        rarLog_.clear();
                        showWinRarWindow_ = true;
                    }
                    if (!entry.isDirectory && isArchiveFile(entry.fullPath)) {
                        if (ImGui::MenuItem("Открыть в WinRAR")) {
                            fs_.winRarOpen(entry.fullPath);
                        }
                        if (ImGui::MenuItem("Распаковать здесь")) {
                            std::string log;
                            fs_.winRarExtract(entry.fullPath, pane.currentDir, "", log);
                            refreshPane(pane);
                        }
                        if (ImGui::MenuItem("Распаковать в отдельную папку")) {
                            std::string log;
                            fs_.winRarExtract(entry.fullPath, pane.currentDir / entry.fullPath.stem(), "", log);
                            refreshPane(pane);
                        }
                    }
                    ImGui::EndMenu();
                }
                if (!entry.isDirectory) {
                    if (isExecutablePe(entry.fullPath)) {
                        if (ImGui::MenuItem("Дизассемблировать в проект...")) {
                            openDisasmForFile(entry.fullPath);
                        }
                    }
                    if (ImGui::MenuItem("Кем занят файл? (Unlocker)")) {
                        lockTargetFile_ = entry.fullPath;
                        lockingProcesses_ = dev_.getLockingProcesses(entry.fullPath);
                        showLockWindow_ = true;
                    }
                    if (pane.selectedPaths.size() >= 2 && ImGui::MenuItem("Сравнить выбранные файлы (Diff)")) {
                        diffLeftPath_ = pane.selectedPaths[0];
                        diffRightPath_ = pane.selectedPaths[1];
                        diffLines_ = dev_.computeDiff(diffLeftPath_, diffRightPath_);
                        showDiffWindow_ = true;
                    }
                }
                if (pane.gitState.isRepo && !gitBadge.empty()) {
                    ImGui::Separator();
                    if (ImGui::BeginMenu("Git (файл)")) {
                        if (ImGui::MenuItem("Показать git diff")) {
                            gitDiffText_ = fs_.gitGetDiff(pane.gitState.repoRoot, entry.fullPath);
                            gitStatusText_ = fs_.gitGetStatusShort(pane.gitState.repoRoot);
                            showGitWindow_ = true;
                        }
                        if (ImGui::MenuItem("Stage (git add)")) {
                            gitLastOk_ = fs_.gitStageFile(pane.gitState.repoRoot, entry.fullPath, gitActionLog_);
                            refreshPane(pane);
                        }
                        if (ImGui::MenuItem("Unstage (git restore --staged)")) {
                            gitLastOk_ = fs_.gitUnstageFile(pane.gitState.repoRoot, entry.fullPath, gitActionLog_);
                            refreshPane(pane);
                        }
                        if (ImGui::MenuItem("Откатить изменения (discard)")) {
                            gitLastOk_ = fs_.gitDiscardFile(pane.gitState.repoRoot, entry.fullPath, gitActionLog_);
                            refreshPane(pane);
                        }
                        ImGui::EndMenu();
                    }
                }
                ImGui::Separator();
                if (ImGui::MenuItem("Скопировать путь")) {
                    fs_.copyToClipboard(FsEngine::wideToUtf8(entry.fullPath.wstring()));
                }
                if (ImGui::MenuItem("Скопировать путь для C++ (\\\\)")) {
                    fs_.copyToClipboard(escapeCppPath(FsEngine::wideToUtf8(entry.fullPath.wstring())));
                }
                if (!entry.isDirectory) {
                    if (ImGui::MenuItem("Скопировать как #include \"...\"")) {
                        fs_.copyToClipboard(std::format("#include \"{}\"", entry.name));
                    }
                    if (ImGui::MenuItem("Скопировать содержимое файла в буфер")) {
                        fs_.copyFileContentToClipboard(entry.fullPath);
                    }
                }
                ImGui::Separator();
                if (ImGui::MenuItem("Переименовать (Shift+F2)")) {
                    singleRenameTarget_ = entry.fullPath;
                    strncpy_s(singleRenameBuf_, entry.name.c_str(), sizeof(singleRenameBuf_) - 1);
                    showSingleRenameWindow_ = true;
                }
                if (ImGui::MenuItem("Создать здесь файл / шаблон...")) {
                    activeLeftPane_ = isLeft;
                    newItemType_ = 0;
                    newItemName_[0] = '\0';
                    showNewItemWindow_ = true;
                }
                if (ImGui::MenuItem("Добавить на полку файлов")) {
                    showFileShelf_ = true;
                    for (const auto& p : pane.selectedPaths) {
                        if (std::find(fileShelf_.begin(), fileShelf_.end(), p) == fileShelf_.end()) {
                            fileShelf_.push_back(p);
                        }
                    }
                }
                if (ImGui::MenuItem("Массовое переименование")) {
                    showRenameWindow_ = true;
                }
                ImGui::Separator();
                if (ImGui::MenuItem("Удалить в корзину (Delete)")) {
                    fs_.deleteToRecycleBin(pane.selectedPaths.empty() ? std::vector<fs::path>{entry.fullPath} : pane.selectedPaths);
                    pane.selectedPaths.clear();
                    refreshPane(pane);
                }
                ImGui::EndPopup();
            }

            int colIdx = 1;
            if (!showFileExtensions_) {
                ImGui::TableSetColumnIndex(colIdx++);
                ImGui::TextDisabled("%s", entry.isDirectory ? "Папка" : entry.extension.c_str());
            }

            ImGui::TableSetColumnIndex(colIdx++);
            if (entry.isDirectory) {
                if (entry.sizeCalculated) {
                    ImGui::TextDisabled("%s", formatSize(entry.size).c_str());
                } else {
                    ImGui::TextDisabled("...");
                }
            } else {
                ImGui::TextUnformatted(formatSize(entry.size).c_str());
            }

            ImGui::TableSetColumnIndex(colIdx);
            ImGui::TextDisabled("%s", entry.lastWriteTime.c_str());
        }

        ImGui::EndTable();
    }

    if (ImGui::BeginPopupContextWindow("EmptySpaceCtx", ImGuiPopupFlags_NoOpenOverItems | ImGuiPopupFlags_MouseButtonRight)) {
        activeLeftPane_ = isLeft;
        if (ImGui::MenuItem("Открыть командную строку в этой папке (CMD)")) {
            fs_.openTerminalAt(pane.currentDir);
        }
        if (ImGui::MenuItem("Открыть Git Bash в этой папке")) {
            fs_.openGitBashAt(pane.currentDir);
        }
        if (ImGui::MenuItem("Открыть папку в VS Code")) {
            fs_.openInVsCode(pane.currentDir);
        }
        ImGui::Separator();
        if (ImGui::MenuItem("Создать файл или шаблон...")) {
            newItemType_ = 0;
            newItemName_[0] = '\0';
            showNewItemWindow_ = true;
        }
        if (ImGui::MenuItem("Создать папку...")) {
            newItemType_ = 1;
            newItemName_[0] = '\0';
            showNewItemWindow_ = true;
        }
        ImGui::EndPopup();
    }

    ImGui::PopID();
}

void AppUI::renderGitWindow() {
    if (!showGitWindow_) return;

    ExplorerPane& activePane = (dualPaneMode_ && !activeLeftPane_) ? rightPane_ : leftPane_;

    ImGui::SetNextWindowSize(ImVec2(760, 620), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Git (Ветки / Commit / Push / Pull)", &showGitWindow_, ImGuiWindowFlags_NoCollapse)) {
        if (!activePane.gitState.isRepo) {
            ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.30f, 1.0f), "Текущая папка не является Git-репозиторием.");
            ImGui::End();
            return;
        }

        const fs::path& repoRoot = activePane.gitState.repoRoot;
        ImGui::Text("Репозиторий: %s", FsEngine::wideToUtf8(repoRoot.wstring()).c_str());

        ImGui::Text("Текущая ветка:");
        ImGui::SameLine();
        ImGui::SetNextItemWidth(260.0f);
        if (ImGui::BeginCombo("##GitBranchCombo", activePane.gitState.branch.c_str())) {
            for (const auto& br : activePane.gitState.allBranches) {
                bool isCurrent = (br == activePane.gitState.branch);
                if (ImGui::Selectable(br.c_str(), isCurrent)) {
                    if (!isCurrent) {
                        gitLastOk_ = fs_.switchGitBranch(repoRoot, br, &gitActionLog_);
                        refreshPane(activePane);
                        gitStatusText_ = fs_.gitGetStatusShort(repoRoot);
                    }
                }
                if (isCurrent) ImGui::SetItemDefaultFocus();
            }
            ImGui::EndCombo();
        }
        ImGui::SameLine();
        if (ImGui::Button("Обновить статус")) {
            refreshPane(activePane);
            gitStatusText_ = fs_.gitGetStatusShort(repoRoot);
        }

        ImGui::Separator();
        ImGui::TextColored(ImVec4(0.45f, 0.72f, 1.0f, 1.0f), "Изменённые файлы (git status --short):");
        ImGui::BeginChild("GitStatusBox", ImVec2(0, 120), true);
        if (gitStatusText_.empty()) {
            ImGui::TextDisabled("Рабочее дерево чистое — изменений нет.");
        } else {
            ImGui::TextUnformatted(gitStatusText_.c_str());
        }
        ImGui::EndChild();

        if (ImGui::SmallButton("Показать git diff")) {
            gitDiffText_ = fs_.gitGetDiff(repoRoot);
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("История коммитов (git log)")) {
            gitLogEntries_ = fs_.gitGetLog(repoRoot, 30);
        }
        if (!gitDiffText_.empty()) {
            ImGui::BeginChild("GitDiffView", ImVec2(0, 120), true, ImGuiWindowFlags_HorizontalScrollbar);
            ImGui::TextUnformatted(gitDiffText_.c_str());
            ImGui::EndChild();
        }
        if (!gitLogEntries_.empty()) {
            ImGui::BeginChild("GitLogView", ImVec2(0, 120), true);
            for (const auto& c : gitLogEntries_) {
                ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.30f, 1.0f), "%s", c.hash.c_str());
                ImGui::SameLine();
                ImGui::TextDisabled("%s | %s", c.date.c_str(), c.author.c_str());
                ImGui::SameLine();
                ImGui::TextUnformatted(c.message.c_str());
            }
            ImGui::EndChild();
        }

        ImGui::Spacing();
        ImGui::Text("Сообщение коммита:");
        ImGui::InputTextMultiline("##CommitMsg", gitCommitMsg_, sizeof(gitCommitMsg_), ImVec2(-1, 70));

        if (ImGui::Button("Stage All (git add -A)")) {
            gitLastOk_ = fs_.gitStageAll(repoRoot, gitActionLog_);
            gitStatusText_ = fs_.gitGetStatusShort(repoRoot);
            refreshPane(activePane);
        }
        ImGui::SameLine();
        if (ImGui::Button("Commit")) {
            gitLastOk_ = fs_.gitCommit(repoRoot, gitCommitMsg_, gitActionLog_);
            if (gitLastOk_) gitCommitMsg_[0] = '\0';
            gitStatusText_ = fs_.gitGetStatusShort(repoRoot);
            refreshPane(activePane);
        }
        ImGui::SameLine();
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.14f, 0.45f, 0.26f, 1.0f));
        if (ImGui::Button("Stage + Commit + Push")) {
            std::string log1, log2, log3;
            bool ok1 = fs_.gitStageAll(repoRoot, log1);
            bool ok2 = ok1 && fs_.gitCommit(repoRoot, gitCommitMsg_, log2);
            bool ok3 = ok2 && fs_.gitPush(repoRoot, log3);
            gitActionLog_ = log1 + "\n" + log2 + "\n" + log3;
            gitLastOk_ = ok1 && ok2 && ok3;
            if (ok2) gitCommitMsg_[0] = '\0';
            gitStatusText_ = fs_.gitGetStatusShort(repoRoot);
            refreshPane(activePane);
        }
        ImGui::PopStyleColor();
        ImGui::SameLine();
        if (ImGui::Button("Push")) {
            gitLastOk_ = fs_.gitPush(repoRoot, gitActionLog_);
            gitStatusText_ = fs_.gitGetStatusShort(repoRoot);
        }
        ImGui::SameLine();
        if (ImGui::Button("Pull")) {
            gitLastOk_ = fs_.gitPull(repoRoot, gitActionLog_);
            gitStatusText_ = fs_.gitGetStatusShort(repoRoot);
            refreshPane(activePane);
        }

        if (!gitActionLog_.empty()) {
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::TextColored(gitLastOk_ ? ImVec4(0.45f, 0.90f, 0.55f, 1.0f) : ImVec4(0.96f, 0.38f, 0.38f, 1.0f), "Вывод Git:");
            ImGui::BeginChild("GitLogBox", ImVec2(0, 0), true, ImGuiWindowFlags_HorizontalScrollbar);
            ImGui::TextUnformatted(gitActionLog_.c_str());
            ImGui::EndChild();
        }
    }
    ImGui::End();
}

void AppUI::renderPermissionsWindow() {
    if (!showPermissionsWindow_) return;

    ImGui::SetNextWindowSize(ImVec2(760, 520), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Права доступа (NTFS ACL)", &showPermissionsWindow_, ImGuiWindowFlags_NoCollapse)) {
        ImGui::TextWrapped("Объект: %s", FsEngine::wideToUtf8(permTargetPath_.wstring()).c_str());
        ImGui::SameLine();
        if (ImGui::SmallButton("Обновить")) {
            permEntries_ = fs_.getFilePermissions(permTargetPath_);
        }
        ImGui::Separator();

        if (ImGui::BeginTable("AclTable", 4, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY, ImVec2(0, 210))) {
            ImGui::TableSetupColumn("Пользователь / Группа");
            ImGui::TableSetupColumn("Права", ImGuiTableColumnFlags_WidthFixed, 160.0f);
            ImGui::TableSetupColumn("Наслед.", ImGuiTableColumnFlags_WidthFixed, 70.0f);
            ImGui::TableSetupColumn("Удалить", ImGuiTableColumnFlags_WidthFixed, 80.0f);
            ImGui::TableHeadersRow();

            for (size_t i = 0; i < permEntries_.size(); ++i) {
                const auto& e = permEntries_[i];
                ImGui::PushID(static_cast<int>(i));
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(e.account.c_str());
                ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(e.rights.c_str());
                ImGui::TableSetColumnIndex(2); ImGui::TextDisabled("%s", e.inherited ? "Да" : "Нет");
                ImGui::TableSetColumnIndex(3);
                if (!e.inherited && ImGui::SmallButton("X")) {
                    permLastOk_ = fs_.removeFilePermission(permTargetPath_, e.account, permRecursive_, permLog_);
                    permEntries_ = fs_.getFilePermissions(permTargetPath_);
                    ImGui::PopID();
                    break;
                }
                ImGui::PopID();
            }
            ImGui::EndTable();
        }

        ImGui::Spacing();
        ImGui::TextColored(ImVec4(0.45f, 0.72f, 1.0f, 1.0f), "Изменить права:");
        ImGui::InputText("Пользователь / Группа", permAccountBuf_, sizeof(permAccountBuf_));
        const char* rightLabels[] = {"Полный доступ (F)", "Изменение (M)", "Чтение и выполнение (RX)", "Только чтение (R)", "Запись (W)"};
        const char* rightCodes[] = {"F", "M", "RX", "R", "W"};
        ImGui::Combo("Уровень прав", &permRightIdx_, rightLabels, IM_ARRAYSIZE(rightLabels));
        ImGui::Checkbox("Применить рекурсивно к вложенным (/T)", &permRecursive_);

        if (ImGui::Button("Разрешить (/grant)")) {
            permLastOk_ = fs_.grantFilePermission(permTargetPath_, permAccountBuf_, rightCodes[permRightIdx_], permRecursive_, permLog_);
            permEntries_ = fs_.getFilePermissions(permTargetPath_);
        }
        ImGui::SameLine();
        if (ImGui::Button("Запретить (/deny)")) {
            permLastOk_ = fs_.denyFilePermission(permTargetPath_, permAccountBuf_, rightCodes[permRightIdx_], permRecursive_, permLog_);
            permEntries_ = fs_.getFilePermissions(permTargetPath_);
        }
        ImGui::SameLine();
        if (ImGui::Button("Отключить наследование")) {
            permLastOk_ = fs_.setPermissionsInheritance(permTargetPath_, false, permRecursive_, permLog_);
            permEntries_ = fs_.getFilePermissions(permTargetPath_);
        }
        ImGui::SameLine();
        if (ImGui::Button("Включить наследование")) {
            permLastOk_ = fs_.setPermissionsInheritance(permTargetPath_, true, permRecursive_, permLog_);
            permEntries_ = fs_.getFilePermissions(permTargetPath_);
        }
        ImGui::SameLine();
        if (ImGui::Button("Сбросить (/reset)")) {
            permLastOk_ = fs_.resetFilePermissions(permTargetPath_, permRecursive_, permLog_);
            permEntries_ = fs_.getFilePermissions(permTargetPath_);
        }

        if (!permLog_.empty()) {
            ImGui::Separator();
            ImGui::TextColored(permLastOk_ ? ImVec4(0.45f, 0.90f, 0.55f, 1.0f) : ImVec4(0.96f, 0.38f, 0.38f, 1.0f), "%s", permLog_.c_str());
        }
    }
    ImGui::End();
}

void AppUI::renderWinRarWindow() {
    if (!showWinRarWindow_) return;
    ExplorerPane& activePane = (dualPaneMode_ && !activeLeftPane_) ? rightPane_ : leftPane_;

    ImGui::SetNextWindowSize(ImVec2(580, 360), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Архиватор WinRAR", &showWinRarWindow_, ImGuiWindowFlags_NoCollapse)) {
        bool installed = !fs_.findWinRarExe(false).empty();
        if (!installed) {
            ImGui::TextColored(ImVec4(0.96f, 0.38f, 0.38f, 1.0f), "WinRAR не обнаружен. Установите WinRAR в Program Files.");
        }

        ImGui::Text("Элементов к упаковке: %zu", rarTargetItems_.size());
        ImGui::InputText("Путь к архиву", rarArchivePathBuf_, sizeof(rarArchivePathBuf_));

        const char* formats[] = {"RAR (.rar)", "ZIP (.zip)"};
        if (ImGui::Combo("Формат", &rarFormatIdx_, formats, IM_ARRAYSIZE(formats))) {
            fs::path p(FsEngine::utf8ToWide(rarArchivePathBuf_));
            p.replace_extension(rarFormatIdx_ == 0 ? L".rar" : L".zip");
            std::string s = FsEngine::wideToUtf8(p.wstring());
            strncpy_s(rarArchivePathBuf_, s.c_str(), sizeof(rarArchivePathBuf_) - 1);
        }

        const char* levels[] = {"Без сжатия (0)", "Скоростной (1)", "Быстрый (2)", "Обычный (3)", "Хороший (4)", "Максимальный (5)"};
        ImGui::Combo("Степень сжатия", &rarCompLevel_, levels, IM_ARRAYSIZE(levels));
        ImGui::InputText("Пароль (необязательно)", rarPasswordBuf_, sizeof(rarPasswordBuf_), ImGuiInputTextFlags_Password);
        ImGui::Checkbox("Удалить исходные файлы после упаковки", &rarDeleteAfter_);

        ImGui::Spacing();
        if (!installed) ImGui::BeginDisabled();
        if (ImGui::Button("Создать архив", ImVec2(180, 30))) {
            WinRarOptions opts;
            opts.format = (rarFormatIdx_ == 0) ? "rar" : "zip";
            opts.compressionLevel = rarCompLevel_;
            opts.password = rarPasswordBuf_;
            opts.deleteSourceAfter = rarDeleteAfter_;
            rarLastOk_ = fs_.winRarCompress(rarTargetItems_, fs::path(FsEngine::utf8ToWide(rarArchivePathBuf_)), opts, rarLog_);
            refreshPane(activePane);
        }
        ImGui::SameLine();
        if (ImGui::Button("Открыть в WinRAR", ImVec2(180, 30))) {
            fs::path targetArchive = (rarTargetItems_.size() == 1 && isArchiveFile(rarTargetItems_[0]))
                ? rarTargetItems_[0]
                : fs::path(FsEngine::utf8ToWide(rarArchivePathBuf_));
            if (!fs_.winRarOpen(targetArchive)) {
                rarLastOk_ = false;
                rarLog_ = "Не удалось открыть архив в WinRAR.";
            }
        }
        if (!installed) ImGui::EndDisabled();

        if (!rarLog_.empty()) {
            ImGui::Separator();
            ImGui::TextColored(rarLastOk_ ? ImVec4(0.45f, 0.90f, 0.55f, 1.0f) : ImVec4(0.96f, 0.38f, 0.38f, 1.0f), "%s", rarLog_.c_str());
        }
    }
    ImGui::End();
}

void AppUI::renderSingleRenameWindow() {
    if (!showSingleRenameWindow_) return;
    ExplorerPane& activePane = (dualPaneMode_ && !activeLeftPane_) ? rightPane_ : leftPane_;

    ImGui::SetNextWindowSize(ImVec2(420, 130), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Переименовать", &showSingleRenameWindow_, ImGuiWindowFlags_NoCollapse)) {
        if (ImGui::InputText("Новое имя", singleRenameBuf_, sizeof(singleRenameBuf_), ImGuiInputTextFlags_EnterReturnsTrue)) {
            if (fs_.renameSingle(singleRenameTarget_, singleRenameBuf_)) refreshPane(activePane);
            showSingleRenameWindow_ = false;
        }
        if (ImGui::Button("Применить", ImVec2(120, 0))) {
            if (fs_.renameSingle(singleRenameTarget_, singleRenameBuf_)) refreshPane(activePane);
            showSingleRenameWindow_ = false;
        }
    }
    ImGui::End();
}

void AppUI::renderFileShelf() {
    ImGui::TextColored(ImVec4(0.45f, 0.72f, 1.0f, 1.0f), "ПОЛКА ФАЙЛОВ (%zu)", fileShelf_.size());
    ImGui::TextWrapped("Соберите сюда файлы из разных папок, чтобы скопировать их в одно место.");
    ImGui::Separator();

    ExplorerPane& activePane = (dualPaneMode_ && !activeLeftPane_) ? rightPane_ : leftPane_;

    if (ImGui::Button("Добавить") && !activePane.selectedPaths.empty()) {
        for (const auto& p : activePane.selectedPaths) {
            if (std::find(fileShelf_.begin(), fileShelf_.end(), p) == fileShelf_.end()) {
                fileShelf_.push_back(p);
            }
        }
    }
    ImGui::SameLine();
    if (ImGui::Button("Очистить")) {
        fileShelf_.clear();
    }

    if (!fileShelf_.empty()) {
        if (ImGui::Button("Скопировать всё сюда", ImVec2(-1, 0))) {
            fs_.copyItems(fileShelf_, activePane.currentDir);
            refreshPane(activePane);
        }
    }

    ImGui::Separator();
    ImGui::BeginChild("ShelfList");
    for (size_t i = 0; i < fileShelf_.size(); ++i) {
        ImGui::PushID(static_cast<int>(i));
        if (ImGui::SmallButton("X")) {
            fileShelf_.erase(fileShelf_.begin() + i);
            ImGui::PopID();
            break;
        }
        ImGui::SameLine();
        std::string nameUtf8 = FsEngine::wideToUtf8(fileShelf_[i].filename().wstring());
        ImGui::TextUnformatted(nameUtf8.c_str());
        ImGui::PopID();
    }
    ImGui::EndChild();
}

void AppUI::renderBatchRenameWindow() {
    if (!showRenameWindow_) return;

    ExplorerPane& activePane = (dualPaneMode_ && !activeLeftPane_) ? rightPane_ : leftPane_;

    ImGui::SetNextWindowSize(ImVec2(480, 260), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Массовое переименование", &showRenameWindow_, ImGuiWindowFlags_NoCollapse)) {
        ImGui::Text("Выбрано элементов: %zu", activePane.selectedPaths.size());
        ImGui::InputText("Найти текст", renameFind_, sizeof(renameFind_));
        ImGui::InputText("Заменить на", renameReplace_, sizeof(renameReplace_));
        ImGui::Separator();
        ImGui::InputText("Префикс с нумерацией", renamePrefix_, sizeof(renamePrefix_));
        ImGui::InputInt("Начальный номер", &renameStartNum_);

        ImGui::Spacing();
        if (ImGui::Button("Применить", ImVec2(140, 0))) {
            fs_.batchRename(activePane.selectedPaths, renameFind_, renameReplace_, renamePrefix_, renameStartNum_);
            refreshPane(activePane);
            showRenameWindow_ = false;
        }
        ImGui::SameLine();
        if (ImGui::Button("Закрыть", ImVec2(140, 0))) {
            showRenameWindow_ = false;
        }
    }
    ImGui::End();
}

void AppUI::renderDeepSearchWindow() {
    if (!showSearchWindow_) return;

    ExplorerPane& activePane = (dualPaneMode_ && !activeLeftPane_) ? rightPane_ : leftPane_;

    ImGui::SetNextWindowSize(ImVec2(780, 520), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Глубокий поиск по подпапкам", &showSearchWindow_, ImGuiWindowFlags_NoCollapse)) {
        std::string currentRootUtf8 = FsEngine::wideToUtf8(activePane.currentDir.wstring());
        ImGui::TextDisabled("Искать внутри: %s", currentRootUtf8.c_str());

        ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - 110.0f);
        if (ImGui::InputTextWithHint("##DeepQuery", "Введите часть имени файла или папки...", deepSearchQuery_, sizeof(deepSearchQuery_), ImGuiInputTextFlags_EnterReturnsTrue)) {
            fs_.startDeepSearch(activePane.currentDir, deepSearchQuery_, showHiddenFiles_);
        }
        ImGui::SameLine();
        if (ImGui::Button("Найти", ImVec2(100, 0))) {
            fs_.startDeepSearch(activePane.currentDir, deepSearchQuery_, showHiddenFiles_);
        }

        if (fs_.isSearching()) {
            ImGui::TextColored(ImVec4(0.35f, 0.78f, 1.0f, 1.0f), "Сканирование... Проверено объектов: %zu", fs_.getScannedCount());
        } else {
            ImGui::TextDisabled("Проверено объектов: %zu", fs_.getScannedCount());
        }

        auto results = fs_.getSearchResults();
        ImGui::Text("Найдено совпадений: %zu", results.size());

        if (ImGui::BeginTable("SearchTable", 2, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable)) {
            ImGui::TableSetupColumn("Имя", ImGuiTableColumnFlags_WidthFixed, 240.0f);
            ImGui::TableSetupColumn("Полный путь");
            ImGui::TableHeadersRow();

            for (const auto& res : results) {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                std::string label = (res.isDirectory ? "[Папка] " : "") + res.name;
                if (ImGui::Selectable(label.c_str(), false, ImGuiSelectableFlags_SpanAllColumns)) {
                    navigateTo(activePane, res.isDirectory ? res.fullPath : res.fullPath.parent_path());
                    if (!res.isDirectory) preview_.requestPreview(res.fullPath);
                    break;
                }
                ImGui::TableSetColumnIndex(1);
                ImGui::TextDisabled("%s", res.fullPathUtf8.c_str());
            }
            ImGui::EndTable();
        }
    }
    ImGui::End();

    if (!showSearchWindow_) {
        fs_.stopDeepSearch();
    }
}

void AppUI::renderArtifactsWindow() {
    if (!showArtifactsWindow_) return;

    ExplorerPane& activePane = (dualPaneMode_ && !activeLeftPane_) ? rightPane_ : leftPane_;

    ImGui::SetNextWindowSize(ImVec2(720, 460), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Очистка артефактов сборки", &showArtifactsWindow_, ImGuiWindowFlags_NoCollapse)) {
        uint64_t totalWaste = 0;
        for (const auto& item : artifacts_) totalWaste += item.size;

        ImGui::Text("Найдено папок кэша/сборки: %zu  |  Общий вес: %s", artifacts_.size(), formatSize(totalWaste).c_str());
        ImGui::SameLine();
        if (ImGui::SmallButton("Пересканировать")) {
            artifacts_ = fs_.scanBuildArtifacts(activePane.currentDir);
        }
        ImGui::Separator();

        float tableHeight = std::max(120.0f, ImGui::GetContentRegionAvail().y - 38.0f);
        if (ImGui::BeginTable("ArtifactsTable", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable, ImVec2(0, tableHeight))) {
            ImGui::TableSetupColumn("Папка", ImGuiTableColumnFlags_WidthFixed, 150.0f);
            ImGui::TableSetupColumn("Относительный путь");
            ImGui::TableSetupColumn("Размер", ImGuiTableColumnFlags_WidthFixed, 100.0f);
            ImGui::TableHeadersRow();

            for (const auto& item : artifacts_) {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::TextUnformatted(item.name.c_str());
                ImGui::TableSetColumnIndex(1);
                ImGui::TextDisabled("%s", item.relativePath.c_str());
                ImGui::TableSetColumnIndex(2);
                ImGui::TextUnformatted(formatSize(item.size).c_str());
            }
            ImGui::EndTable();
        }

        if (!artifacts_.empty()) {
            if (ImGui::Button("Удалить все найденные папки", ImVec2(240, 0))) {
                std::vector<fs::path> toDelete;
                for (const auto& item : artifacts_) toDelete.push_back(item.fullPath);
                fs_.deletePaths(toDelete);
                artifacts_.clear();
                refreshPane(activePane);
            }
        }
    }
    ImGui::End();
}

void AppUI::renderDuplicatesWindow() {
    if (!showDuplicatesWindow_) return;

    ExplorerPane& activePane = (dualPaneMode_ && !activeLeftPane_) ? rightPane_ : leftPane_;

    ImGui::SetNextWindowSize(ImVec2(780, 480), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Поиск дубликатов файлов", &showDuplicatesWindow_, ImGuiWindowFlags_NoCollapse)) {
        ImGui::Text("Найдено групп идентичных файлов (по SHA-256): %zu", duplicates_.size());
        ImGui::SameLine();
        if (ImGui::SmallButton("Пересканировать")) {
            duplicates_ = fs_.findDuplicates(activePane.currentDir);
        }
        ImGui::Separator();

        ImGui::BeginChild("DupList", ImVec2(0, -38.0f), true);
        for (size_t g = 0; g < duplicates_.size(); ++g) {
            const auto& grp = duplicates_[g];
            ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.30f, 1.0f), "Группа #%zu — %s (SHA-256: %s...)",
                               g + 1, formatSize(grp.fileSize).c_str(), grp.sha256.substr(0, 12).c_str());
            for (const auto& f : grp.files) {
                ImGui::BulletText("%s", FsEngine::wideToUtf8(f.wstring()).c_str());
            }
            ImGui::Separator();
        }
        if (duplicates_.empty()) {
            ImGui::TextDisabled("Дубликаты в текущей директории не найдены.");
        }
        ImGui::EndChild();

        if (!duplicates_.empty()) {
            if (ImGui::Button("Удалить лишние копии (оставить по 1 оригиналу)", ImVec2(360, 0))) {
                std::vector<fs::path> toRemove;
                for (const auto& grp : duplicates_) {
                    for (size_t i = 1; i < grp.files.size(); ++i) {
                        toRemove.push_back(grp.files[i]);
                    }
                }
                fs_.deletePaths(toRemove);
                duplicates_.clear();
                refreshPane(activePane);
            }
        }
    }
    ImGui::End();
}

void AppUI::renderNewItemWindow() {
    if (!showNewItemWindow_) return;

    ExplorerPane& activePane = (dualPaneMode_ && !activeLeftPane_) ? rightPane_ : leftPane_;

    ImGui::SetNextWindowSize(ImVec2(440, 220), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Создание объекта", &showNewItemWindow_, ImGuiWindowFlags_NoCollapse)) {
        ImGui::RadioButton("Файл", &newItemType_, 0);
        ImGui::SameLine();
        ImGui::RadioButton("Папка", &newItemType_, 1);

        ImGui::InputText("Имя", newItemName_, sizeof(newItemName_));

        if (newItemType_ == 0) {
            ImGui::TextDisabled("Быстрые шаблоны для разработчика:");
            if (ImGui::SmallButton("CMakeLists.txt")) {
                fs_.createNewFile(activePane.currentDir, "CMakeLists.txt",
                    "cmake_minimum_required(VERSION 3.20)\nproject(App LANGUAGES CXX)\nset(CMAKE_CXX_STANDARD 20)\nadd_executable(App main.cpp)\n");
                refreshPane(activePane);
                showNewItemWindow_ = false;
            }
            ImGui::SameLine();
            if (ImGui::SmallButton(".gitignore")) {
                fs_.createNewFile(activePane.currentDir, ".gitignore",
                    "build/\n.vs/\n*.exe\n*.obj\n*.pdb\nnode_modules/\n");
                refreshPane(activePane);
                showNewItemWindow_ = false;
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("main.cpp")) {
                fs_.createNewFile(activePane.currentDir, "main.cpp",
                    "#include <iostream>\n\nint main() {\n    std::cout << \"Hello, World!\\n\";\n    return 0;\n}\n");
                refreshPane(activePane);
                showNewItemWindow_ = false;
            }
        }

        ImGui::Separator();
        if (ImGui::Button("Создать", ImVec2(130, 0))) {
            if (newItemType_ == 0) fs_.createNewFile(activePane.currentDir, newItemName_);
            else fs_.createNewFolder(activePane.currentDir, newItemName_);
            refreshPane(activePane);
            showNewItemWindow_ = false;
        }
    }
    ImGui::End();
}

void AppUI::renderFileLockWindow() {
    if (!showLockWindow_) return;

    ImGui::SetNextWindowSize(ImVec2(680, 340), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Инспектор блокировок файла", &showLockWindow_, ImGuiWindowFlags_NoCollapse)) {
        ImGui::TextWrapped("Файл: %s", FsEngine::wideToUtf8(lockTargetFile_.wstring()).c_str());
        if (ImGui::SmallButton("Обновить статус")) {
            lockingProcesses_ = dev_.getLockingProcesses(lockTargetFile_);
        }
        ImGui::Separator();

        if (lockingProcesses_.empty()) {
            ImGui::TextColored(ImVec4(0.45f, 0.88f, 0.55f, 1.0f), "Файл свободен — ни один процесс его не удерживает.");
        } else {
            if (ImGui::BeginTable("LockTable", 4, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY)) {
                ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 70.0f);
                ImGui::TableSetupColumn("Процесс", ImGuiTableColumnFlags_WidthFixed, 160.0f);
                ImGui::TableSetupColumn("Путь");
                ImGui::TableSetupColumn("Действие", ImGuiTableColumnFlags_WidthFixed, 110.0f);
                ImGui::TableHeadersRow();

                for (size_t i = 0; i < lockingProcesses_.size(); ++i) {
                    const auto& proc = lockingProcesses_[i];
                    ImGui::PushID(static_cast<int>(i));
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    ImGui::Text("%u", proc.pid);
                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextUnformatted(proc.appName.c_str());
                    ImGui::TableSetColumnIndex(2);
                    ImGui::TextDisabled("%s", proc.exePath.c_str());
                    ImGui::TableSetColumnIndex(3);
                    if (ImGui::SmallButton("Завершить")) {
                        if (dev_.killProcessByPid(proc.pid)) {
                            lockingProcesses_ = dev_.getLockingProcesses(lockTargetFile_);
                            ImGui::PopID();
                            break;
                        }
                    }
                    ImGui::PopID();
                }
                ImGui::EndTable();
            }
        }
    }
    ImGui::End();
}

void AppUI::renderPortKillerWindow() {
    if (!showPortKillerWindow_) return;

    ImGui::SetNextWindowSize(ImVec2(820, 500), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Инспектор занятых портов", &showPortKillerWindow_, ImGuiWindowFlags_NoCollapse)) {
        ImGui::SetNextItemWidth(240.0f);
        ImGui::InputTextWithHint("##PortFilter", "Фильтр по порту или процессу...", portFilter_, sizeof(portFilter_));
        ImGui::SameLine();
        if (ImGui::Button("Обновить список")) {
            activePorts_ = dev_.getActiveTcpPorts();
        }

        std::string filterStr = portFilter_;
        std::transform(filterStr.begin(), filterStr.end(), filterStr.begin(), ::tolower);

        if (ImGui::BeginTable("PortsTable", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable)) {
            ImGui::TableSetupColumn("Порт", ImGuiTableColumnFlags_WidthFixed, 75.0f);
            ImGui::TableSetupColumn("Статус", ImGuiTableColumnFlags_WidthFixed, 105.0f);
            ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 70.0f);
            ImGui::TableSetupColumn("Процесс");
            ImGui::TableSetupColumn("Действие", ImGuiTableColumnFlags_WidthFixed, 95.0f);
            ImGui::TableHeadersRow();

            for (size_t i = 0; i < activePorts_.size(); ++i) {
                const auto& p = activePorts_[i];
                std::string portStr = std::to_string(p.port);
                std::string procLower = p.processName;
                std::transform(procLower.begin(), procLower.end(), procLower.begin(), ::tolower);

                if (!filterStr.empty() && portStr.find(filterStr) == std::string::npos && procLower.find(filterStr) == std::string::npos) {
                    continue;
                }

                ImGui::PushID(static_cast<int>(i));
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::Text("%u", p.port);
                ImGui::TableSetColumnIndex(1);
                if (p.state == "LISTEN") {
                    ImGui::TextColored(ImVec4(0.45f, 0.88f, 0.55f, 1.0f), "%s", p.state.c_str());
                } else {
                    ImGui::TextDisabled("%s", p.state.c_str());
                }
                ImGui::TableSetColumnIndex(2);
                ImGui::Text("%u", p.pid);
                ImGui::TableSetColumnIndex(3);
                ImGui::TextUnformatted(p.processName.c_str());
                ImGui::TableSetColumnIndex(4);
                if (p.pid > 4 && ImGui::SmallButton("Убить")) {
                    if (dev_.killProcessByPid(p.pid)) {
                        activePorts_ = dev_.getActiveTcpPorts();
                        ImGui::PopID();
                        break;
                    }
                }
                ImGui::PopID();
            }
            ImGui::EndTable();
        }
    }
    ImGui::End();
}

void AppUI::renderGrepWindow() {
    if (!showGrepWindow_) return;

    ExplorerPane& activePane = (dualPaneMode_ && !activeLeftPane_) ? rightPane_ : leftPane_;

    ImGui::SetNextWindowSize(ImVec2(860, 540), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Поиск по содержимому кода (Grep)", &showGrepWindow_, ImGuiWindowFlags_NoCollapse)) {
        ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - 220.0f);
        if (ImGui::InputTextWithHint("##GrepInput", "Введите функцию, переменную или строку...", grepQuery_, sizeof(grepQuery_), ImGuiInputTextFlags_EnterReturnsTrue)) {
            dev_.startGrep(activePane.currentDir, grepQuery_, grepCaseSensitive_);
        }
        ImGui::SameLine();
        ImGui::Checkbox("Регистр", &grepCaseSensitive_);
        ImGui::SameLine();
        if (ImGui::Button("Искать", ImVec2(95, 0))) {
            dev_.startGrep(activePane.currentDir, grepQuery_, grepCaseSensitive_);
        }

        auto results = dev_.getGrepResults();
        if (dev_.isGrepping()) {
            ImGui::TextColored(ImVec4(0.35f, 0.78f, 1.0f, 1.0f), "Поиск... Проверено файлов: %zu  |  Совпадений: %zu",
                               dev_.getGrepFilesScanned(), results.size());
        } else {
            ImGui::TextDisabled("Проверено файлов: %zu  |  Совпадений: %zu", dev_.getGrepFilesScanned(), results.size());
        }

        if (ImGui::BeginTable("GrepTable", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable)) {
            ImGui::TableSetupColumn("Файл", ImGuiTableColumnFlags_WidthFixed, 230.0f);
            ImGui::TableSetupColumn("Строка", ImGuiTableColumnFlags_WidthFixed, 65.0f);
            ImGui::TableSetupColumn("Фрагмент кода");
            ImGui::TableHeadersRow();

            for (size_t i = 0; i < results.size(); ++i) {
                const auto& m = results[i];
                ImGui::PushID(static_cast<int>(i));
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                if (ImGui::Selectable(m.relPath.c_str(), false, ImGuiSelectableFlags_SpanAllColumns)) {
                    navigateTo(activePane, m.filePath.parent_path());
                    showQuickLook_ = true;
                    preview_.requestPreview(m.filePath, m.lineNumber);
                    ImGui::PopID();
                    break;
                }
                ImGui::TableSetColumnIndex(1);
                ImGui::TextDisabled("%d", m.lineNumber);
                ImGui::TableSetColumnIndex(2);
                ImGui::TextUnformatted(m.linePreview.c_str());
                ImGui::PopID();
            }
            ImGui::EndTable();
        }
    }
    ImGui::End();

    if (!showGrepWindow_) {
        dev_.stopGrep();
    }
}

void AppUI::renderDiffWindow() {
    if (!showDiffWindow_) return;

    ImGui::SetNextWindowSize(ImVec2(920, 580), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Сравнение файлов (Diff)", &showDiffWindow_, ImGuiWindowFlags_NoCollapse)) {
        ImGui::TextColored(ImVec4(0.95f, 0.45f, 0.45f, 1.0f), "- %s", FsEngine::wideToUtf8(diffLeftPath_.filename().wstring()).c_str());
        ImGui::SameLine();
        ImGui::TextDisabled("  vs  ");
        ImGui::SameLine();
        ImGui::TextColored(ImVec4(0.45f, 0.90f, 0.55f, 1.0f), "+ %s", FsEngine::wideToUtf8(diffRightPath_.filename().wstring()).c_str());
        ImGui::Separator();

        ImGui::BeginChild("DiffScroll", ImVec2(0, 0), true, ImGuiWindowFlags_HorizontalScrollbar);
        for (const auto& dl : diffLines_) {
            if (dl.op == DiffLine::Op::Remove) {
                ImGui::TextColored(ImVec4(0.96f, 0.42f, 0.42f, 1.0f), "- %4d |      | %s", dl.leftLine, dl.text.c_str());
            } else if (dl.op == DiffLine::Op::Add) {
                ImGui::TextColored(ImVec4(0.42f, 0.92f, 0.52f, 1.0f), "+      | %4d | %s", dl.rightLine, dl.text.c_str());
            } else {
                ImGui::TextDisabled("  %4d | %4d | %s", dl.leftLine, dl.rightLine, dl.text.c_str());
            }
        }
        ImGui::EndChild();
    }
    ImGui::End();
}

void AppUI::renderPathInspectorWindow() {
    if (!showPathWindow_) return;

    ImGui::SetNextWindowSize(ImVec2(860, 520), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Менеджер переменной среды PATH", &showPathWindow_, ImGuiWindowFlags_NoCollapse)) {
        ImGui::TextDisabled("Битые (несуществующие) пути подсвечены красным, дубликаты — жёлтым.");
        if (!pathSaveStatus_.empty()) {
            ImGui::TextColored(ImVec4(0.45f, 0.90f, 0.55f, 1.0f), "%s", pathSaveStatus_.c_str());
        }
        ImGui::Separator();

        float tableHeight = std::max(140.0f, ImGui::GetContentRegionAvail().y - 38.0f);
        if (ImGui::BeginTable("PathTable", 4, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable, ImVec2(0, tableHeight))) {
            ImGui::TableSetupColumn("Область", ImGuiTableColumnFlags_WidthFixed, 85.0f);
            ImGui::TableSetupColumn("Статус", ImGuiTableColumnFlags_WidthFixed, 110.0f);
            ImGui::TableSetupColumn("Путь");
            ImGui::TableSetupColumn("Удалить", ImGuiTableColumnFlags_WidthFixed, 80.0f);
            ImGui::TableHeadersRow();

            for (size_t i = 0; i < envPaths_.size(); ++i) {
                const auto& e = envPaths_[i];
                ImGui::PushID(static_cast<int>(i));
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::TextDisabled("%s", e.isSystem ? "Система" : "Юзер");
                ImGui::TableSetColumnIndex(1);
                if (!e.exists) {
                    ImGui::TextColored(ImVec4(0.96f, 0.38f, 0.38f, 1.0f), "Не найден");
                } else if (e.isDuplicate) {
                    ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.30f, 1.0f), "Дубликат");
                } else {
                    ImGui::TextColored(ImVec4(0.45f, 0.88f, 0.55f, 1.0f), "OK");
                }
                ImGui::TableSetColumnIndex(2);
                ImGui::TextUnformatted(e.rawValue.c_str());
                ImGui::TableSetColumnIndex(3);
                if (ImGui::SmallButton("X")) {
                    envPaths_.erase(envPaths_.begin() + i);
                    ImGui::PopID();
                    break;
                }
                ImGui::PopID();
            }
            ImGui::EndTable();
        }

        if (ImGui::Button("Удалить все битые и дубликаты", ImVec2(240, 0))) {
            std::erase_if(envPaths_, [](const PathVarEntry& e) { return !e.exists || e.isDuplicate; });
        }
        ImGui::SameLine();
        if (ImGui::Button("Сохранить в реестр", ImVec2(180, 0))) {
            if (dev_.saveEnvironmentPaths(envPaths_)) {
                pathSaveStatus_ = "Сохранено! Новые консоли получат обновлённый PATH.";
            } else {
                pathSaveStatus_ = "Ошибка записи (для системного PATH нужны права администратора).";
            }
        }
    }
    ImGui::End();
}

void AppUI::renderDisasmWindow() {
    if (!showDisasmWindow_) return;

    ExplorerPane& activePane = (dualPaneMode_ && !activeLeftPane_) ? rightPane_ : leftPane_;

    ImGui::SetNextWindowSize(ImVec2(760, 500), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Меню дизассемблирования (PE -> Проект)", &showDisasmWindow_, ImGuiWindowFlags_NoCollapse)) {
        ImGui::TextColored(ImVec4(0.45f, 0.72f, 1.0f, 1.0f), "1. Исходный файл и путь сохранения");
        ImGui::Separator();

        ImGui::Text("Входной файл (.exe / .dll):");
        ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - 105.0f);
        if (ImGui::InputText("##DisasmInputFile", disasmInputPath_, sizeof(disasmInputPath_))) {
            disasmTargetPe_ = fs::path(FsEngine::utf8ToWide(disasmInputPath_));
        }
        ImGui::SameLine();
        if (ImGui::Button("Обзор...##PickPe", ImVec2(95, 0))) {
            std::wstring picked = pickExecutableFileDialog();
            if (!picked.empty()) {
                openDisasmForFile(fs::path(picked));
            }
        }

        ImGui::Spacing();
        ImGui::Text("Папка сохранения результатов:");
        ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - 105.0f);
        ImGui::InputText("##DisasmOutDir", disasmOutDir_, sizeof(disasmOutDir_));
        ImGui::SameLine();
        if (ImGui::Button("Обзор...##PickOut", ImVec2(95, 0))) {
            std::wstring pickedDir = pickFolderDialog();
            if (!pickedDir.empty()) {
                std::string outUtf8 = FsEngine::wideToUtf8(pickedDir);
                strncpy_s(disasmOutDir_, outUtf8.c_str(), sizeof(disasmOutDir_) - 1);
            }
        }

        if (ImGui::SmallButton("Рядом с файлом") && !disasmTargetPe_.empty()) {
            fs::path p = disasmTargetPe_.parent_path() / (disasmTargetPe_.stem().wstring() + L"_disasm_project");
            std::string s = FsEngine::wideToUtf8(p.wstring());
            strncpy_s(disasmOutDir_, s.c_str(), sizeof(disasmOutDir_) - 1);
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("В текущую папку проводника")) {
            std::wstring stem = disasmTargetPe_.empty() ? L"output" : disasmTargetPe_.stem().wstring();
            fs::path p = activePane.currentDir / (stem + L"_disasm_project");
            std::string s = FsEngine::wideToUtf8(p.wstring());
            strncpy_s(disasmOutDir_, s.c_str(), sizeof(disasmOutDir_) - 1);
        }

        ImGui::Spacing();
        ImGui::Spacing();
        ImGui::TextColored(ImVec4(0.45f, 0.72f, 1.0f, 1.0f), "2. Параметры дизассемблирования");
        ImGui::Separator();

        const char* formats[] = {
            "C++ / CMake проект (CMakeLists.txt + main.cpp + pe_reconstructed.hpp + build.bat)",
            "MASM проект (CMakeLists.txt + main.asm + imports.inc + build.bat)",
            "NASM проект (Makefile + main.asm + build.bat)"
        };
        ImGui::SetNextItemWidth(-1);
        ImGui::Combo("##DisasmFormat", &disasmFormatIdx_, formats, IM_ARRAYSIZE(formats));

        ImGui::Spacing();
        ImGui::Checkbox("Виртуальные адреса (VA)", &disasmIncludeAddr_);
        ImGui::SameLine(260);
        ImGui::Checkbox("Машинные байты (Hex)", &disasmIncludeBytes_);

        ImGui::Checkbox("Извлекать строки (.rdata)", &disasmExtractStrings_);
        ImGui::SameLine(260);
        ImGui::Checkbox("Метки переходов (loc_...)", &disasmGenerateLabels_);

        ImGui::Spacing();
        ImGui::Checkbox("Без лимита инструкций", &disasmNoLimit_);
        if (!disasmNoLimit_) {
            ImGui::SameLine();
            ImGui::SetNextItemWidth(180);
            ImGui::InputInt("Макс. инструкций", &disasmMaxInsns_, 10000, 50000);
            if (disasmMaxInsns_ < 100) disasmMaxInsns_ = 100;
        }

        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();

        bool running = dev_.isDisassembling();
        bool validInput = !disasmTargetPe_.empty() && strlen(disasmOutDir_) > 0;

        if (running) {
            ImGui::TextColored(ImVec4(0.35f, 0.78f, 1.0f, 1.0f), "Обработка... Инструкций: %zu", dev_.getDisasmProgress());
            ImGui::SameLine();
            if (ImGui::Button("Остановить", ImVec2(140, 0))) {
                dev_.stopDisassembly();
            }
        } else {
            if (!validInput) ImGui::BeginDisabled();
            if (ImGui::Button("Запустить дизассемблирование", ImVec2(260, 32))) {
                DisasmOptions opts;
                opts.format = static_cast<DisasmProjectFormat>(disasmFormatIdx_);
                opts.outputDir = fs::path(FsEngine::utf8ToWide(disasmOutDir_));
                opts.includeAddresses = disasmIncludeAddr_;
                opts.includeHexBytes = disasmIncludeBytes_;
                opts.extractStrings = disasmExtractStrings_;
                opts.generateLabels = disasmGenerateLabels_;
                opts.maxInstructions = disasmNoLimit_ ? SIZE_MAX : static_cast<size_t>(disasmMaxInsns_);
                dev_.startDisassembly(disasmTargetPe_, opts);
            }
            if (!validInput) ImGui::EndDisabled();
        }

        DisasmResult res = dev_.getDisasmResult();
        if (!res.statusMessage.empty()) {
            ImGui::Spacing();
            ImGui::Separator();
            if (res.success) {
                ImGui::TextColored(ImVec4(0.45f, 0.90f, 0.55f, 1.0f), "%s", res.statusMessage.c_str());
                ImGui::Text("Архитектура: %s  |  Инструкций: %zu  |  Импортов: %zu  |  Строк: %zu",
                            res.architecture.c_str(), res.instructionCount, res.importsCount, res.stringsCount);
                ImGui::TextDisabled("Путь: %s", FsEngine::wideToUtf8(res.generatedProjectDir.wstring()).c_str());

                if (ImGui::Button("Открыть папку в проводнике")) {
                    navigateTo(activePane, res.generatedProjectDir);
                    refreshPane(activePane);
                }
                ImGui::SameLine();
                if (ImGui::Button("Открыть в VS Code")) {
                    fs_.openInVsCode(res.generatedProjectDir);
                }
            } else {
                ImGui::TextColored(ImVec4(0.96f, 0.38f, 0.38f, 1.0f), "%s", res.statusMessage.c_str());
            }
        }
    }
    ImGui::End();
}

void AppUI::renderRecoveryWindow() {
    if (!showRecoveryWindow_) return;

    ImGui::SetNextWindowSize(ImVec2(920, 560), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Восстановление окончательно удалённых файлов (NTFS $MFT)", &showRecoveryWindow_, ImGuiWindowFlags_NoCollapse)) {
        ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.30f, 1.0f), "Требуются права администратора. Сохраняйте файлы на другой диск.");

        if (!drives_.empty()) {
            if (recoveryDriveIdx_ >= static_cast<int>(drives_.size())) recoveryDriveIdx_ = 0;
            ImGui::SetNextItemWidth(120.0f);
            if (ImGui::BeginCombo("Диск", drives_[recoveryDriveIdx_].letter.c_str())) {
                for (int i = 0; i < static_cast<int>(drives_.size()); ++i) {
                    bool sel = (i == recoveryDriveIdx_);
                    if (ImGui::Selectable(drives_[i].letter.c_str(), sel)) recoveryDriveIdx_ = i;
                }
                ImGui::EndCombo();
            }
        }

        ImGui::SameLine();
        ImGui::SetNextItemWidth(220.0f);
        ImGui::InputTextWithHint("##RecFilter", "Фильтр по имени (.png, doc...)", recoveryFilterBuf_, sizeof(recoveryFilterBuf_));
        ImGui::SameLine();

        wchar_t driveChar = drives_.empty() ? L'C' : drives_[recoveryDriveIdx_].rootPath.wstring()[0];
        if (recovery_.isScanning()) {
            if (ImGui::Button("Остановить")) recovery_.stopScan();
        } else {
            if (ImGui::Button("Сканировать $MFT")) {
                recovery_.startScan(driveChar, recoveryFilterBuf_);
            }
        }

        ImGui::TextDisabled("Проверено записей: %llu | %s",
                            static_cast<unsigned long long>(recovery_.getScannedRecords()),
                            recovery_.getLastStatus().c_str());

        auto latest = recovery_.getResults();
        if (latest.size() != recoveryItems_.size()) {
            recoveryItems_ = latest;
        }

        ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - 210.0f);
        ImGui::InputText("Папка сохранения", recoveryOutDirBuf_, sizeof(recoveryOutDirBuf_));
        ImGui::SameLine();
        if (ImGui::Button("Восстановить выбранные", ImVec2(200, 0))) {
            std::vector<DeletedFileEntry> toRecover;
            for (const auto& item : recoveryItems_) {
                if (item.selected) toRecover.push_back(item);
            }
            recoveryLastOk_ = recovery_.recoverFiles(
                driveChar, toRecover, fs::path(FsEngine::utf8ToWide(recoveryOutDirBuf_)), recoveryLog_
            );
        }

        if (!recoveryLog_.empty()) {
            ImGui::TextColored(recoveryLastOk_ ? ImVec4(0.45f, 0.90f, 0.55f, 1.0f) : ImVec4(0.96f, 0.38f, 0.38f, 1.0f), "%s", recoveryLog_.c_str());
        }

        ImGui::Separator();
        if (ImGui::BeginTable("RecoveryTable", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable)) {
            ImGui::TableSetupColumn("##Sel", ImGuiTableColumnFlags_WidthFixed, 32.0f);
            ImGui::TableSetupColumn("Имя");
            ImGui::TableSetupColumn("Тип", ImGuiTableColumnFlags_WidthFixed, 75.0f);
            ImGui::TableSetupColumn("Размер", ImGuiTableColumnFlags_WidthFixed, 100.0f);
            ImGui::TableSetupColumn("Изменён", ImGuiTableColumnFlags_WidthFixed, 130.0f);
            ImGui::TableHeadersRow();

            for (size_t i = 0; i < recoveryItems_.size(); ++i) {
                auto& item = recoveryItems_[i];
                ImGui::PushID(static_cast<int>(i));
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::Checkbox("##rec", &item.selected);
                ImGui::TableSetColumnIndex(1);
                ImGui::TextUnformatted(item.name.c_str());
                ImGui::TableSetColumnIndex(2);
                ImGui::TextDisabled("%s", item.extension.c_str());
                ImGui::TableSetColumnIndex(3);
                ImGui::TextUnformatted(formatSize(item.size).c_str());
                ImGui::TableSetColumnIndex(4);
                ImGui::TextDisabled("%s", item.modifiedTime.c_str());
                ImGui::PopID();
            }
            ImGui::EndTable();
        }
    }
    ImGui::End();
}
