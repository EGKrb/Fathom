cmake_minimum_required(VERSION 3.15)
project(extracmds CXX)

# Path to the x64dbg plugin SDK (the "pluginsdk" folder of an x64dbg release)
set(X64DBG_SDK "$ENV{LOCALAPPDATA}/Microsoft/WinGet/Packages/x64dbg.x64dbg_Microsoft.Winget.Source_8wekyb3d8bbwe/pluginsdk"
    CACHE PATH "x64dbg pluginsdk directory")

if(NOT EXISTS "${X64DBG_SDK}/_plugins.h")
    message(FATAL_ERROR "x64dbg plugin SDK not found in '${X64DBG_SDK}', pass -DX64DBG_SDK=<path to pluginsdk>")
endif()

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(ARCH x64)
    set(PLUGIN_EXT .dp64)
else()
    set(ARCH x32)
    set(PLUGIN_EXT .dp32)
endif()

add_library(extracmds SHARED src/extracmds.cpp src/emucmds.cpp src/toolcmds.cpp src/ttmodel.cpp)
target_compile_features(extracmds PRIVATE cxx_std_17)
target_include_directories(extracmds PRIVATE "${X64DBG_SDK}")
# Time Travel: the .ftt reader of x64dbg (src/dbg/ftt) and its LZ4 (lz4.dll ships with x64dbg)
target_include_directories(extracmds PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../src/dbg/ftt")
# EXTRACMDS_BUILD: TtModel exported, for the Time Travel tab of ExtraCmdsGui.dll (ttmodel.h)
target_compile_definitions(extracmds PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS UNICODE _UNICODE EXTRACMDS_BUILD)
if(ARCH STREQUAL "x64")
    set(LZ4_LIB "${CMAKE_CURRENT_SOURCE_DIR}/../src/dbg/lz4/lz4_x64.lib")
else()
    set(LZ4_LIB "${CMAKE_CURRENT_SOURCE_DIR}/../src/dbg/lz4/lz4_x86.lib")
endif()
# jansson (jansson.dll ships with x64dbg): the results of the emulator (emu.* commands)
if(ARCH STREQUAL "x64")
    set(JANSSON_LIB "${X64DBG_SDK}/jansson/jansson_x64.lib")
else()
    set(JANSSON_LIB "${X64DBG_SDK}/jansson/jansson_x86.lib")
endif()
target_link_libraries(extracmds PRIVATE "${X64DBG_SDK}/${ARCH}dbg.lib" "${X64DBG_SDK}/${ARCH}bridge.lib" "${LZ4_LIB}" "${JANSSON_LIB}")
set_target_properties(extracmds PROPERTIES SUFFIX "${PLUGIN_EXT}" PREFIX "" OUTPUT_NAME "ExtraCmds")
if(MSVC)
    target_compile_options(extracmds PRIVATE /W4 /utf-8)
endif()

# Optional GUI: the dockable "HvKdFusion" and "Time Travel" tabs, in ExtraCmdsGui.dll next to the plugin
# (see src/extracmdsgui.h): the plugin itself never links Qt, because x64dbg's plugin loader does not load
# a plugin that imports Qt's GUI modules in headless.exe. Built only when Qt5 is found and its ABI matches
# x64dbg's own Qt 5.12.12 (same arch and MSVC): point CMAKE_PREFIX_PATH at x64dbg's Qt, e.g.
# -DCMAKE_PREFIX_PATH=<repo>/build64/_deps/qt5-src. Qt is 64-bit only here: the 32-bit plugin has no tabs.
option(EXTRACMDS_GUI "Build ExtraCmdsGui.dll, the HvKdFusion and Time Travel tabs (needs Qt5 matching x64dbg)" ON)
if(EXTRACMDS_GUI AND ARCH STREQUAL "x64")
    find_package(Qt5 COMPONENTS Core Gui Widgets QUIET)
    if(Qt5_FOUND)
        add_library(extracmdsgui SHARED src/extracmdsgui.cpp src/hvkdpanel.cpp src/ttpanel.cpp)
        set_target_properties(extracmdsgui PROPERTIES AUTOMOC ON OUTPUT_NAME "ExtraCmdsGui")
        target_compile_features(extracmdsgui PRIVATE cxx_std_17)
        target_include_directories(extracmdsgui PRIVATE "${X64DBG_SDK}" "${CMAKE_CURRENT_SOURCE_DIR}/../src/dbg/ftt")
        # EXTRACMDS_GUI_BUILD: ExtraCmds' TtModel imported, one model for the tab and the tt.* commands
        target_compile_definitions(extracmdsgui PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS UNICODE _UNICODE
            EXTRACMDS_GUI EXTRACMDS_GUI_BUILD)
        target_link_libraries(extracmdsgui PRIVATE extracmds Qt5::Core Qt5::Gui Qt5::Widgets
            "${X64DBG_SDK}/${ARCH}dbg.lib" "${X64DBG_SDK}/${ARCH}bridge.lib" "${LZ4_LIB}")
        if(MSVC)
            target_compile_options(extracmdsgui PRIVATE /W4 /utf-8)
        endif()
        message(STATUS "extracmds: ExtraCmdsGui.dll (HvKdFusion and Time Travel tabs) with Qt5 ${Qt5_VERSION}")
    else()
        message(STATUS "extracmds: Qt5 not found, commands only (no ExtraCmdsGui.dll)")
    endif()
endif()
