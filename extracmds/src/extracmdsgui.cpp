// ExtraCmdsGui.dll: the exports ExtraCmds calls to get its tabs (see extracmdsgui.h)
#include "extracmdsgui.h"
#include "ttpanel.h"

extern "C" __declspec(dllexport) void* ExtraCmdsGuiCreateHvKdPanel(const HvKdContext* context)
{
    return context ? CreateHvKdPanel(*context) : nullptr;
}

extern "C" __declspec(dllexport) void* ExtraCmdsGuiCreateTimeTravelPanel()
{
    return CreateTimeTravelPanel();
}
