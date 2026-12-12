// ExtraCmdsGui.dll: the tabs of ExtraCmds (HvKdFusion, Time Travel), apart from the plugin.
//
// x64dbg's plugin loader does not load, in headless.exe, a plugin that imports Qt's GUI modules: had
// ExtraCmds.dp64 linked Qt, none of its commands would exist there. So ExtraCmds is Qt-free, and its
// plugsetup loads this DLL (next to it in plugins\) only when x64dbg has its GUI, and asks it for the
// tabs. The Time Travel tab works on ExtraCmds' TtModel, exported by ExtraCmds (ttmodel.h): the tab and
// the tt.* commands share one model. Built for x64 only, when Qt5 matching x64dbg's is found.
#pragma once

#include "hvkdpanel.h"

#define EXTRACMDS_GUI_DLL L"ExtraCmdsGui.dll"

// Each returns a QWidget* (no parent: GuiAddQWidgetTab hands it to x64dbg), nullptr when the tab cannot
// be built (no QApplication, no HvKdFusion folder)
using ExtraCmdsGuiCreateHvKdPanelFn = void* (*)(const HvKdContext* context);
using ExtraCmdsGuiCreateTimeTravelPanelFn = void* (*)();
#define EXTRACMDS_GUI_CREATE_HVKD "ExtraCmdsGuiCreateHvKdPanel"
#define EXTRACMDS_GUI_CREATE_TIME_TRAVEL "ExtraCmdsGuiCreateTimeTravelPanel"
