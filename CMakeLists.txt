cmake_minimum_required(VERSION 3.20)
project(FastExplorer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(FetchContent)

FetchContent_Declare(
    imgui
    GIT_REPOSITORY https://github.com/ocornut/imgui.git
    GIT_TAG v1.91.5
)

FetchContent_Declare(
    stb
    GIT_REPOSITORY https://github.com/nothings/stb.git
    GIT_TAG master
)

set(CAPSTONE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_CSTOOL OFF CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_SHARED OFF CACHE BOOL "" FORCE)
set(CAPSTONE_ARCHITECTURE_DEFAULT OFF CACHE BOOL "" FORCE)
set(CAPSTONE_X86_SUPPORT ON CACHE BOOL "" FORCE)
set(CAPSTONE_ARM64_SUPPORT ON CACHE BOOL "" FORCE)

FetchContent_Declare(
    capstone
    GIT_REPOSITORY https://github.com/capstone-engine/capstone.git
    GIT_TAG 5.0.3
)

FetchContent_MakeAvailable(imgui stb capstone)

add_library(imgui_lib STATIC
    "${imgui_SOURCE_DIR}/imgui.cpp"
    "${imgui_SOURCE_DIR}/imgui_draw.cpp"
    "${imgui_SOURCE_DIR}/imgui_tables.cpp"
    "${imgui_SOURCE_DIR}/imgui_widgets.cpp"
    "${imgui_SOURCE_DIR}/backends/imgui_impl_win32.cpp"
    "${imgui_SOURCE_DIR}/backends/imgui_impl_dx11.cpp"
)

target_include_directories(imgui_lib PUBLIC
    "${imgui_SOURCE_DIR}"
    "${imgui_SOURCE_DIR}/backends"
)

add_executable(FastExplorer WIN32
    src/main.cpp
    src/core/fs_engine.cpp
    src/core/dev_tools.cpp
    src/core/ntfs_recovery.cpp
    src/preview/preview_engine.cpp
    src/ui/app_ui.cpp
    src/resources.rc
)

target_include_directories(FastExplorer PRIVATE
    src
    "${stb_SOURCE_DIR}"
    "${capstone_SOURCE_DIR}/include"
)

target_compile_definitions(FastExplorer PRIVATE
    UNICODE
    _UNICODE
    NOMINMAX
    WIN32_LEAN_MEAN
)

if(MSVC)
    target_compile_options(FastExplorer PRIVATE /utf-8)
endif()

target_link_libraries(FastExplorer PRIVATE
    imgui_lib
    capstone
    d3d11
    dxgi
    d3dcompiler
    bcrypt
    shell32
    rstrtmgr
    iphlpapi
    ws2_32
    advapi32
)

add_custom_command(TARGET FastExplorer POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
        "${CMAKE_SOURCE_DIR}/src/assets"
        "$<TARGET_FILE_DIR:FastExplorer>/assets"
)