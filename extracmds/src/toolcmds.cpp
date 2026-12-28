// Analysis tools driven from the debugger (ExtraCmds): NoVmp (VMProtect devirtualization, novmp\), angr and
// miasm (Python, analysis\). They work on the debuggee as it is now: its module image read from memory
// (NoVmp), or a minidump of the process made by the command (angr, miasm).
//
//   novmp [address[, rva ...]]           devirtualizes the VMProtect 3.x virtual machines of the module that
//                                        contains address (default: the selection, else cip): NoVmp for
//                                        x64, NoVmp32 for x86; rva: only these VM entries; vipbase:<value>
//                                        passed to -vipbase. $result = the routines lifted
//   angr.symbolic [address, size]        a memory range angr makes symbolic (no argument: forget them)
//   angr.explore find[, avoid ...]       explores the paths from the current thread's state to find, not
//                                        through avoid; $result = 1 if found (the input in the log)
//   angr.apply                           writes the input found into the debuggee
//   miasm.ir [address]                   miasm's IR of the function at address
//   miasm.symb [address[, end]]          symbolic execution of it by miasm: what it computes, simplified
//   analysis.setup                       installs the Python packages (pip install -r analysis\requirements.txt)
//   binja [address]                      opens the module that contains address, read from memory, in Binary
//                                        Ninja at address
//   remill.lift [address[, size]]        the function lifted to LLVM IR by remill
//   revng.decompile [address]            the function decompiled to C by rev.ng (built for Windows)
//   vmpeel.scan [address]                vmpeel (vmpeel\): the VMProtect 3.x VM entries of the module that
//                                        contains address, read from memory, and their family; $result = count
//   vmpeel.devirt [address[, rva ...]]   vmpeel's devirtualization of that module: each VM through the engines
//                                        of its family (NoVmp / NoVmp32, MogVMP, the dynamic engine), with
//                                        engine:<auto|novmp|mog|dyn>; $result = the VMs devirtualized
//   vmpeel.identify [address]            vmpeel's peel: the packers, protectors and obfuscators of the module's
//                                        file; $result = what it found
//   vmpeel.peel [address]                every layer taken off the module's file; $result = the layers
//   vmpeel.setup                         installs vmpeel's Python packages (pip install -r vmpeel\requirements.txt)
//   sextant.open [address]               Sextant (sextant\): the module's file in Sextant's window at address
//   sextant.decompile [address]          Sextant's C of the function (calls' results inlined, the project's types)
//   sextant.refine [address]             the structures and arrays of the function's pointers recovered, given to
//                                        every function they go through (in the project), then its C
//   sextant.names [address]              Sextant's library signatures applied to the module; the functions it
//                                        names become labels, their prototypes comments; $result = labels set
//   sextant.setup                        downloads Sextant's pack of library signatures (sextant sigupdate)
//   die.scan [address][, memory]         DiE-Helper (die\): Detect It Easy's detections for the module's file (or its
//                                        image read from memory); $result = how many
//   die.packing [address][, memory]      DiE-Helper's packing analysis: verdict, indicators, OEP candidates (commented
//                                        in the debuggee), unpacking hint; $result = the packing score (0 - 100)
//   die.open [address][, memory]         the module in DiE-Helper's window
//   die.update                           updates DiE's signature database (diec --update)
#include "toolcmds.h"

#include "common.h"

#include "jansson/jansson.h"

#include <fstream>
#include <functional>
#include <sstream>
#include <vector>

using namespace extracmds;

#define LOG_PREFIX EXTRACMDS_LOG_PREFIX

namespace
{
    struct Range
    {
        duint address;
        duint size;
    };
    std::vector<Range> gSymbolic;                         // angr.symbolic
    std::vector<std::pair<duint, std::string>> gSolution; // angr.explore: address, bytes (hex)

    std::wstring FindFolder(const std::vector<std::wstring> & candidates, const std::wstring & file)
    {
        auto root = X64dbgRoot();
        for(auto & candidate : candidates)
        {
            auto folder = FullPath(Utf16ToUtf8(root + L"\\" + candidate));
            if(GetFileAttributesW((folder + L"\\" + file).c_str()) != INVALID_FILE_ATTRIBUTES)
                return folder;
        }
        return {};
    }

    // analysis\ in a release, ..\analysis for a development build (bin\x64)
    std::wstring AnalysisDir()
    {
        auto folder = FindFolder({ L"analysis", L"..\\analysis" }, L"fathom_miasm.py");
        if(folder.empty())
            _plugin_logputs(LOG_PREFIX "analysis\\ not found (fathom_angr.py, fathom_miasm.py)");
        return folder;
    }

    std::string TempDir(const wchar_t* name)
    {
        wchar_t temp[MAX_PATH] = L"";
        GetTempPathW(_countof(temp), temp);
        std::wstring folder = std::wstring(temp) + L"Fathom";
        CreateDirectoryW(folder.c_str(), nullptr);
        folder += std::wstring(L"\\") + name;
        CreateDirectoryW(folder.c_str(), nullptr);
        return Utf16ToUtf8(folder);
    }

    void SetResult(const char* name, duint value)
    {
        char command[64];
        sprintf_s(command, "mov %s, 0x%llX", name, (unsigned long long)value);
        DbgCmdExecDirect(command);
    }

    bool EvalArgument(const char* text, duint & value)
    {
        bool ok = false;
        value = DbgEval(text, &ok);
        if(!ok)
            _plugin_logprintf(LOG_PREFIX "invalid expression: %s\n", text);
        return ok;
    }

    // The address of a command: its argument, else the selection in the disassembly, else cip
    bool TargetAddress(int argc, char* argv[], int index, duint & address)
    {
        if(argc > index)
            return EvalArgument(argv[index], address);
        bool ok = false;
        address = DbgEval("dis.sel()", &ok);
        if(!ok || !address)
            address = DbgValFromString("cip");
        return true;
    }

    std::string Hex(duint value)
    {
        char text[32];
        sprintf_s(text, "0x%llX", (unsigned long long)value);
        return text;
    }

    // The debuggee saved now (x64dbg's minidump command): what angr and miasm load
    bool DumpNow(std::string & file)
    {
        if(!DbgIsDebugging())
        {
            _plugin_logputs(LOG_PREFIX "not debugging");
            return false;
        }
        file = TempDir(L"analysis") + "\\debuggee_" + std::to_string(GetCurrentProcessId()) + ".dmp";
        DeleteFileW(Utf8ToUtf16(file).c_str());
        if(!Exec("minidump " + Quote(file)) || GetFileAttributesW(Utf8ToUtf16(file).c_str()) == INVALID_FILE_ATTRIBUTES)
        {
            _plugin_logprintf(LOG_PREFIX "cannot save the debuggee to %s\n", file.c_str());
            return false;
        }
        return true;
    }

    json_t* ReadJson(const std::string & file)
    {
        std::ifstream f(Utf8ToUtf16(file), std::ios::binary);
        std::stringstream text;
        text << f.rdbuf();
        json_error_t error;
        return json_loads(text.str().c_str(), 0, &error);
    }

    // Runs a script of analysis\ on a dump of the debuggee; result: its JSON result (or nullptr)
    json_t* RunAnalysis(const wchar_t* script, const std::wstring & arguments)
    {
        auto folder = AnalysisDir();
        if(folder.empty())
            return nullptr;
        std::string dump;
        if(!DumpNow(dump))
            return nullptr;
        auto result = TempDir(L"analysis") + "\\result_" + std::to_string(GetCurrentProcessId()) + ".json";
        DeleteFileW(Utf8ToUtf16(result).c_str());
        const std::wstring commandLine = L"--result " + QuoteArgument(Utf8ToUtf16(result)) + L" " + arguments;
        // the dump goes where the script expects it: replace the %DUMP% placeholder
        std::wstring line = commandLine;
        auto at = line.find(L"%DUMP%");
        if(at != std::wstring::npos)
            line.replace(at, 6, QuoteArgument(Utf8ToUtf16(dump)));
        RunPythonToLog(folder, script, line);
        DeleteFileW(Utf8ToUtf16(dump).c_str());
        json_t* root = ReadJson(result);
        DeleteFileW(Utf8ToUtf16(result).c_str());
        if(!root)
        {
            _plugin_logprintf(LOG_PREFIX "%s gave no result (is the Python package installed? analysis.setup)\n", Utf16ToUtf8(script).c_str());
            return nullptr;
        }
        if(!json_is_true(json_object_get(root, "ok")))
        {
            const char* error = json_string_value(json_object_get(root, "error"));
            _plugin_logprintf(LOG_PREFIX "%s failed: %s\n", Utf16ToUtf8(script).c_str(), error ? error : "?");
        }
        return root;
    }

    std::wstring Arch()
    {
#ifdef _WIN64
        return L"x64";
#else
        return L"x86";
#endif
    }

    // --------------------------------------------------------------------------------------- novmp ---
    // The module image as it is in memory, made a PE file whose sections are at their virtual addresses
    // (raw = virtual), with the image base where it is loaded: what NoVmp and Binary Ninja read. PE32 and
    // PE32+; machine: the module's IMAGE_FILE_MACHINE_*
    bool DumpModule(duint address, const wchar_t* tool, std::string & file, duint & base, std::string & name, WORD & machine)
    {
        bool ok = false;
        base = DbgEval(("mod.base(" + Hex(address) + ")").c_str(), &ok);
        if(!ok || !base)
        {
            _plugin_logprintf(LOG_PREFIX "no module at %s\n", Hex(address).c_str());
            return false;
        }
        char moduleName[MAX_MODULE_SIZE] = "";
        DbgGetModuleAt(base, moduleName);
        name = moduleName;
        IMAGE_DOS_HEADER dos = {};
        IMAGE_NT_HEADERS32 nt32 = {};
        if(!DbgMemRead(base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE || !DbgMemRead(base + dos.e_lfanew, &nt32, sizeof(nt32)) ||
                nt32.Signature != IMAGE_NT_SIGNATURE)
        {
            _plugin_logprintf(LOG_PREFIX "no PE header at %s\n", Hex(base).c_str());
            return false;
        }
        machine = nt32.FileHeader.Machine;
        const bool pe64 = nt32.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        const duint size = nt32.OptionalHeader.SizeOfImage; // same offset in PE32 and PE32+
        if(!size || size > 0x40000000)
        {
            _plugin_logprintf(LOG_PREFIX "unexpected image size %s\n", Hex(size).c_str());
            return false;
        }
        std::vector<uint8_t> image(size);
        for(duint page = 0; page < size; page += 0x1000)
            DbgMemRead(base + page, image.data() + page, (duint)std::min<duint>(0x1000, size - page)); // unreadable pages: zero
        IMAGE_SECTION_HEADER* section = nullptr;
        WORD sections = 0;
        if(pe64)
        {
            auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(image.data() + dos.e_lfanew);
            nt->OptionalHeader.ImageBase = base;
            nt->OptionalHeader.FileAlignment = nt->OptionalHeader.SectionAlignment;
            section = IMAGE_FIRST_SECTION(nt);
            sections = nt->FileHeader.NumberOfSections;
        }
        else
        {
            auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(image.data() + dos.e_lfanew);
            nt->OptionalHeader.ImageBase = (DWORD)base;
            nt->OptionalHeader.FileAlignment = nt->OptionalHeader.SectionAlignment;
            section = IMAGE_FIRST_SECTION(nt);
            sections = nt->FileHeader.NumberOfSections;
        }
        for(WORD i = 0; i < sections; i++, section++)
        {
            if(section->VirtualAddress >= size)
                continue;
            section->PointerToRawData = section->VirtualAddress;
            const DWORD virtualSize = section->Misc.VirtualSize ? section->Misc.VirtualSize : section->SizeOfRawData;
            section->SizeOfRawData = (DWORD)std::min<duint>(virtualSize, size - section->VirtualAddress);
        }
        auto folder = TempDir(tool) + "\\" + name + "_" + Hex(base);
        CreateDirectoryW(Utf8ToUtf16(folder).c_str(), nullptr);
        // the file name of the module (with its extension), else its name
        std::string fileName = name;
        char modulePath[MAX_PATH] = "";
        if(DbgFunctions()->ModPathFromAddr(base, modulePath, _countof(modulePath)) && *modulePath)
        {
            fileName = modulePath;
            const auto slash = fileName.find_last_of("\\/");
            if(slash != std::string::npos)
                fileName = fileName.substr(slash + 1);
        }
        file = folder + "\\" + fileName;
        std::ofstream out(Utf8ToUtf16(file), std::ios::binary);
        out.write(reinterpret_cast<const char*>(image.data()), image.size());
        return (bool)out;
    }

    // ---------------------------------------------------------------------------------- binja ---
    // Binary Ninja: binaryninja.exe of FATHOM_BINARYNINJA, else of its usual install folders
    std::wstring FindBinaryNinja()
    {
        wchar_t buffer[MAX_PATH] = L"";
        std::vector<std::wstring> candidates;
        if(GetEnvironmentVariableW(L"FATHOM_BINARYNINJA", buffer, _countof(buffer)))
            candidates.push_back(buffer);
        if(GetEnvironmentVariableW(L"LOCALAPPDATA", buffer, _countof(buffer)))
            candidates.push_back(std::wstring(buffer) + L"\\Programs\\Vector35\\BinaryNinja\\binaryninja.exe");
        if(GetEnvironmentVariableW(L"ProgramFiles", buffer, _countof(buffer)))
            candidates.push_back(std::wstring(buffer) + L"\\Vector35\\BinaryNinja\\binaryninja.exe");
        for(auto & candidate : candidates)
        {
            auto path = candidate;
            if(GetFileAttributesW(path.c_str()) & FILE_ATTRIBUTE_DIRECTORY && GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES)
                path += L"\\binaryninja.exe";
            if(GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES)
                return path;
        }
        return {};
    }

    // binja [address]: the module that contains address, read from memory (as it is now, at its load
    // address), opened in Binary Ninja at address (its binaryninja: URL, which Binary Ninja confirms)
    bool CbBinja(int argc, char* argv[])
    {
        duint address = 0;
        if(!TargetAddress(argc, argv, 1, address))
            return false;
        auto binja = FindBinaryNinja();
        if(binja.empty())
        {
            _plugin_logputs(LOG_PREFIX "Binary Ninja not found: install it, or set FATHOM_BINARYNINJA to its binaryninja.exe");
            return false;
        }
        std::string file, name;
        duint base = 0;
        WORD machine = 0;
        if(!DumpModule(address, L"binja", file, base, name, machine))
            return false;
        std::string url = "binaryninja:///";
        for(char ch : file)
            url.push_back(ch == '\\' ? '/' : ch);
        url += "?expr=" + Hex(address);
        std::wstring commandLine = QuoteArgument(binja) + L" " + QuoteArgument(Utf8ToUtf16(url));
        STARTUPINFOW si = { sizeof(si) };
        PROCESS_INFORMATION pi = {};
        if(!CreateProcessW(nullptr, &commandLine[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi))
        {
            _plugin_logprintf(LOG_PREFIX "cannot start Binary Ninja (error %u)\n", GetLastError());
            return false;
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        _plugin_logprintf(LOG_PREFIX "%s (read from memory at %s) opened in Binary Ninja at %s: %s\n", name.c_str(), Hex(base).c_str(),
                          Hex(address).c_str(), file.c_str());
        SetResult("$result", pi.dwProcessId);
        return true;
    }

    bool CbNoVmp(int argc, char* argv[])
    {
        duint address = 0;
        if(!TargetAddress(argc, argv, 1, address))
            return false;
        std::string file, name;
        duint base = 0;
        WORD machine = 0;
        if(!DumpModule(address, L"novmp", file, base, name, machine))
            return false;
        if(machine != IMAGE_FILE_MACHINE_AMD64 && machine != IMAGE_FILE_MACHINE_I386)
        {
            _plugin_logputs(LOG_PREFIX "NoVmp devirtualizes x64 and x86 code: this module is neither");
            return false;
        }
        // NoVmp.exe for VMProtect's x64 virtual machine, NoVmp32.exe (Fathom's port) for the x86 one
        const bool x86 = machine == IMAGE_FILE_MACHINE_I386;
        const std::wstring novmp = x86 ? L"NoVmp32.exe" : L"NoVmp.exe";
        const std::wstring vtildump = x86 ? L"vtildump32.exe" : L"vtildump.exe";
        auto tools = FindFolder({ L"novmp", x86 ? L"..\\novmp\\build32" : L"..\\novmp\\build" }, novmp);
        if(tools.empty())
        {
            _plugin_logprintf(LOG_PREFIX "%s not found (novmp\\ of the release)\n", Utf16ToUtf8(novmp).c_str());
            return false;
        }
        std::wstring commandLine = QuoteArgument(tools + L"\\" + novmp) + L" " + QuoteArgument(Utf8ToUtf16(file));
        std::wstring vms;
        for(int i = 2; i < argc; i++)
        {
            // vipbase:<value>: the base VMProtect's encrypted VIP is relative to (NoVmp's -vipbase)
            if(_strnicmp(argv[i], "vipbase:", 8) == 0)
            {
                duint vipbase = 0;
                if(!EvalArgument(argv[i] + 8, vipbase))
                    return false;
                wchar_t text[48];
                swprintf_s(text, L" -vipbase %llx", (unsigned long long)vipbase);
                commandLine += text;
                continue;
            }
            duint rva = 0;
            if(!EvalArgument(argv[i], rva))
                return false;
            wchar_t text[32];
            swprintf_s(text, L" %llx", (unsigned long long)rva);
            vms += text;
        }
        if(!vms.empty())
            commandLine += L" -vms" + vms;
        _plugin_logprintf(LOG_PREFIX "NoVmp on %s (%s, image read from memory: %s)\n", name.c_str(), Hex(base).c_str(), file.c_str());
        const auto folder = Utf8ToUtf16(file.substr(0, file.find_last_of('\\')));
        RunToLog(commandLine, folder, novmp);
        // the routines NoVmp lifted: vms\<rva>.optimized.vtil
        std::vector<std::wstring> routines;
        WIN32_FIND_DATAW find = {};
        HANDLE h = FindFirstFileW((folder + L"\\vms\\*.optimized.vtil").c_str(), &find);
        if(h != INVALID_HANDLE_VALUE)
        {
            do
                routines.push_back(folder + L"\\vms\\" + find.cFileName);
            while(FindNextFileW(h, &find));
            FindClose(h);
        }
        if(routines.empty())
            _plugin_logprintf(LOG_PREFIX "no VMProtect virtual machine lifted in %s\n", name.c_str());
        else
        {
            _plugin_logprintf(LOG_PREFIX "%zu routines lifted in %s\\vms\n", routines.size(), Utf16ToUtf8(folder).c_str());
            // their VTIL as text (vtildump), when there are few
            if(routines.size() <= 4 && GetFileAttributesW((tools + L"\\" + vtildump).c_str()) != INVALID_FILE_ATTRIBUTES)
                for(auto & routine : routines)
                    RunToLog(QuoteArgument(tools + L"\\" + vtildump) + L" " + QuoteArgument(routine), folder, vtildump);
        }
        SetResult("$result", routines.size());
        return true;
    }

    // -------------------------------------------------------------------------------------- vmpeel ---
    // vmpeel (https://github.com/EGKrb/vmpeel): vmpeel\ in a release (vmpfuse.py, src\py\, dist\ with its
    // engines), ..\vmpeel for a development build (the submodule, after its build.ps1)
    std::wstring VmpeelDir()
    {
        auto folder = FindFolder({ L"vmpeel", L"..\\vmpeel" }, L"vmpfuse.py");
        if(folder.empty())
            _plugin_logputs(LOG_PREFIX "vmpeel\\ not found (vmpfuse.py)");
        return folder;
    }

    // its Python: vmpeel\.venv if there is one, else the PATH's (vmpeel.setup installs the packages)
    std::wstring VmpeelPython(const std::wstring & folder)
    {
        const std::wstring venv = folder + L"\\.venv\\Scripts\\python.exe";
        if(GetFileAttributesW(venv.c_str()) != INVALID_FILE_ATTRIBUTES)
            return venv;
        return FindPython();
    }

    bool RunVmpeel(const std::wstring & folder, const std::wstring & arguments, const std::wstring & workdir)
    {
        auto python = VmpeelPython(folder);
        if(python.empty())
        {
            _plugin_logputs(LOG_PREFIX "vmpeel: Python not found on the PATH (python.exe or py.exe)");
            return false;
        }
        return RunToLog(QuoteArgument(python) + L" -X utf8 " + QuoteArgument(folder + L"\\vmpfuse.py") + L" " + arguments, workdir, L"vmpeel");
    }

    // The path of the module's file (what peel works on: the file as it was before the loader ran)
    bool ModuleFile(duint address, std::string & path, std::string & name)
    {
        bool ok = false;
        const duint base = DbgEval(("mod.base(" + Hex(address) + ")").c_str(), &ok);
        char modulePath[MAX_PATH] = "";
        if(!ok || !base || !DbgFunctions()->ModPathFromAddr(base, modulePath, _countof(modulePath)) || !*modulePath)
        {
            _plugin_logprintf(LOG_PREFIX "no module file at %s\n", Hex(address).c_str());
            return false;
        }
        path = modulePath;
        char moduleName[MAX_MODULE_SIZE] = "";
        DbgGetModuleAt(base, moduleName);
        name = moduleName;
        return true;
    }

    // vmpeel.scan [address]: vmpfuse-vtil scan (vmpfuse-vtil32 for an x86 module) on the module read from memory
    bool CbVmpeelScan(int argc, char* argv[])
    {
        duint address = 0;
        if(!TargetAddress(argc, argv, 1, address))
            return false;
        auto folder = VmpeelDir();
        if(folder.empty())
            return false;
        std::string file, name;
        duint base = 0;
        WORD machine = 0;
        if(!DumpModule(address, L"vmpeel", file, base, name, machine))
            return false;
        const std::wstring tool = machine == IMAGE_FILE_MACHINE_I386 ? L"vmpfuse-vtil32.exe" : L"vmpfuse-vtil.exe";
        if(GetFileAttributesW((folder + L"\\dist\\" + tool).c_str()) == INVALID_FILE_ATTRIBUTES)
        {
            _plugin_logprintf(LOG_PREFIX "vmpeel: dist\\%s not found\n", Utf16ToUtf8(tool).c_str());
            return false;
        }
        const auto work = Utf8ToUtf16(file.substr(0, file.find_last_of('\\')));
        const std::wstring json = work + L"\\scan.json";
        DeleteFileW(json.c_str());
        _plugin_logprintf(LOG_PREFIX "vmpeel: VM entries of %s (%s, image read from memory)\n", name.c_str(), Hex(base).c_str());
        // the readable report in the log, then the JSON one for $result (cmd /c: its redirection)
        RunToLog(QuoteArgument(folder + L"\\dist\\" + tool) + L" scan " + QuoteArgument(Utf8ToUtf16(file)), work, tool);
        RunToLog(L"cmd /c \"" + QuoteArgument(folder + L"\\dist\\" + tool) + L" scan " + QuoteArgument(Utf8ToUtf16(file)) + L" -json > " +
                 QuoteArgument(json) + L"\"", work, tool);
        json_t* root = ReadJson(Utf16ToUtf8(json));
        size_t entries = root ? json_array_size(json_object_get(root, "vm_entries")) : 0;
        if(root)
            json_decref(root);
        SetResult("$result", entries);
        return root != nullptr;
    }

    // vmpeel.devirt [address[, rva ...]] [engine:<e>]: vmpfuse.py devirt on the module read from memory; the
    // report (devirt.json) and the engines' outputs in %TEMP%\Fathom\vmpeel\<module>_<base>\devirt
    bool CbVmpeelDevirt(int argc, char* argv[])
    {
        duint address = 0;
        if(!TargetAddress(argc, argv, 1, address))
            return false;
        auto folder = VmpeelDir();
        if(folder.empty())
            return false;
        std::wstring vms, engine;
        for(int i = 2; i < argc; i++)
        {
            if(_strnicmp(argv[i], "engine:", 7) == 0)
            {
                engine = Utf8ToUtf16(argv[i] + 7);
                continue;
            }
            duint rva = 0;
            if(!EvalArgument(argv[i], rva))
                return false;
            wchar_t text[32];
            swprintf_s(text, L" %llx", (unsigned long long)rva);
            vms += text;
        }
        std::string file, name;
        duint base = 0;
        WORD machine = 0;
        if(!DumpModule(address, L"vmpeel", file, base, name, machine))
            return false;
        const auto work = Utf8ToUtf16(file.substr(0, file.find_last_of('\\')));
        const std::wstring out = work + L"\\devirt", json = out + L"\\devirt.json";
        CreateDirectoryW(out.c_str(), nullptr);
        DeleteFileW(json.c_str());
        std::wstring arguments = L"devirt " + QuoteArgument(Utf8ToUtf16(file)) + L" --out " + QuoteArgument(out) + L" --json " + QuoteArgument(json);
        if(!vms.empty())
            arguments += L" --vms" + vms;
        if(!engine.empty())
            arguments += L" --engine " + engine;
        _plugin_logprintf(LOG_PREFIX "vmpeel: devirtualizing %s (%s, image read from memory: %s)\n", name.c_str(), Hex(base).c_str(), file.c_str());
        RunVmpeel(folder, arguments, work);
        json_t* root = ReadJson(Utf16ToUtf8(json));
        if(!root)
        {
            _plugin_logputs(LOG_PREFIX "vmpeel gave no report (are its Python packages installed? vmpeel.setup)");
            SetResult("$result", 0);
            return false;
        }
        size_t done = 0, index;
        json_t* vm;
        json_array_foreach(json_object_get(root, "vms"), index, vm)
            if(json_is_true(json_object_get(vm, "ok")))
                done++;
        const size_t total = json_array_size(json_object_get(root, "vms"));
        json_decref(root);
        _plugin_logprintf(LOG_PREFIX "vmpeel: %zu of %zu VMs devirtualized, report %s\n", done, total, Utf16ToUtf8(json).c_str());
        SetResult("$result", done);
        return true;
    }

    // vmpeel.identify [address]: peel identify on the module's file
    bool CbVmpeelIdentify(int argc, char* argv[])
    {
        duint address = 0;
        if(!TargetAddress(argc, argv, 1, address))
            return false;
        auto folder = VmpeelDir();
        std::string path, name;
        if(folder.empty() || !ModuleFile(address, path, name))
            return false;
        const std::wstring work = Utf8ToUtf16(TempDir(L"vmpeel"));
        const std::wstring json = work + L"\\identify_" + std::to_wstring(GetCurrentProcessId()) + L".json";
        DeleteFileW(json.c_str());
        _plugin_logprintf(LOG_PREFIX "vmpeel: identifying %s (%s)\n", name.c_str(), path.c_str());
        auto python = VmpeelPython(folder);
        if(python.empty())
        {
            _plugin_logputs(LOG_PREFIX "vmpeel: Python not found on the PATH (python.exe or py.exe)");
            return false;
        }
        RunToLog(L"cmd /c \"" + QuoteArgument(python) + L" -X utf8 " + QuoteArgument(folder + L"\\vmpfuse.py") + L" peel identify " +
                 QuoteArgument(Utf8ToUtf16(path)) + L" --json > " + QuoteArgument(json) + L"\"", work, L"vmpeel");
        json_t* root = ReadJson(Utf16ToUtf8(json));
        DeleteFileW(json.c_str());
        if(!root)
        {
            _plugin_logputs(LOG_PREFIX "vmpeel gave no result (are its Python packages installed? vmpeel.setup)");
            SetResult("$result", 0);
            return false;
        }
        // the format, then each finding with its confidence and evidence
        const char* format = json_string_value(json_object_get(root, "format"));
        const char* compiler = json_string_value(json_object_get(json_array_get(json_object_get(root, "compiler"), 0), "name"));
        _plugin_logprintf("format: %s%s%s\n", format ? format : "?", compiler ? ", " : "", compiler ? compiler : "");
        size_t index;
        json_t* finding;
        json_t* findings = json_object_get(root, "findings");
        json_array_foreach(findings, index, finding)
        {
            const char* kind = json_string_value(json_object_get(finding, "kind"));
            const char* what = json_string_value(json_object_get(finding, "name"));
            _plugin_logprintf("%-12s %s (%lld%%)\n", kind ? kind : "?", what ? what : "?",
                              (long long)json_integer_value(json_object_get(finding, "confidence")));
            size_t i;
            json_t* evidence;
            json_array_foreach(json_object_get(finding, "evidence"), i, evidence)
                if(json_is_string(evidence))
                    _plugin_logprintf("             - %s\n", json_string_value(evidence));
        }
        const size_t count = json_array_size(findings);
        if(!count)
            _plugin_logputs("no packer, protector or obfuscator found");
        json_decref(root);
        SetResult("$result", count);
        return true;
    }

    // vmpeel.peel [address]: peel auto on the module's file, the layers in %TEMP%\Fathom\vmpeel\<module>_peel
    bool CbVmpeelPeel(int argc, char* argv[])
    {
        duint address = 0;
        if(!TargetAddress(argc, argv, 1, address))
            return false;
        auto folder = VmpeelDir();
        std::string path, name;
        if(folder.empty() || !ModuleFile(address, path, name))
            return false;
        const std::wstring out = Utf8ToUtf16(TempDir(L"vmpeel")) + L"\\" + Utf8ToUtf16(name) + L"_peel";
        CreateDirectoryW(out.c_str(), nullptr);
        const std::wstring context = out + L"\\context.json";
        DeleteFileW(context.c_str());
        _plugin_logprintf(LOG_PREFIX "vmpeel: peeling %s (%s) into %s\n", name.c_str(), path.c_str(), Utf16ToUtf8(out).c_str());
        RunVmpeel(folder, L"peel auto " + QuoteArgument(Utf8ToUtf16(path)) + L" --out " + QuoteArgument(out), out);
        json_t* root = ReadJson(Utf16ToUtf8(context));
        if(!root)
        {
            _plugin_logputs(LOG_PREFIX "vmpeel gave no context.json (are its Python packages installed? vmpeel.setup)");
            SetResult("$result", 0);
            return false;
        }
        // context.json: a step per file looked into, the module's file first; each other file came out of a
        // layer taken off (an unpacked image, an extracted assembly...)
        const size_t steps = json_array_size(root);
        const size_t layers = steps ? steps - 1 : 0;
        json_decref(root);
        _plugin_logprintf(LOG_PREFIX "vmpeel: %zu layer(s) taken off, %s\n", layers, Utf16ToUtf8(context).c_str());
        SetResult("$result", layers);
        return true;
    }

    bool CbVmpeelSetup(int, char* [])
    {
        auto folder = VmpeelDir();
        auto python = folder.empty() ? std::wstring() : VmpeelPython(folder);
        if(folder.empty() || python.empty())
        {
            _plugin_logputs(LOG_PREFIX "vmpeel.setup needs Python on the PATH and the vmpeel\\ folder");
            return false;
        }
        // --user outside a virtual environment (vmpeel\.venv or an activated one), as analysis.setup does
        const bool venv = GetEnvironmentVariableW(L"VIRTUAL_ENV", nullptr, 0) != 0 || python.find(L"\\.venv\\") != std::wstring::npos;
        std::wstring commandLine = QuoteArgument(python) + L" -m pip install " + (venv ? L"" : L"--user ") + L"-r " + QuoteArgument(folder + L"\\requirements.txt");
        return RunToLog(commandLine, folder, L"pip");
    }

    // ------------------------------------------------------------------------------------- Sextant ---
    // Sextant (https://github.com/EGKrb/sextant): sextant\ in a release (its portable build: sextant.exe,
    // sextant-gui.exe), ..\sextant\dist\pyinstaller\Sextant for a development build (the submodule, after its
    // packaging\make_setup.ps1). It works on the module's file; its project (names, types, prototypes, the
    // structures it recovers) is kept in x64dbg's db\sextant\, one per module file.
    std::wstring SextantDir()
    {
        auto folder = FindFolder({ L"sextant", L"..\\sextant\\dist\\pyinstaller\\Sextant" }, L"sextant.exe");
        if(folder.empty())
            _plugin_logputs(LOG_PREFIX "Sextant not found: extract Fathom_<version>_sextant.zip into the release folder "
                            "(sextant\\sextant.exe)");
        return folder;
    }

    // The module's file, its image base in the file, and the project Sextant keeps for it
    struct SextantModule
    {
        std::string path;           // the module's file
        std::string name;
        duint base = 0;             // where it is loaded
        duint fileBase = 0;         // its image base in the file (Sextant's addresses)
        std::wstring project;       // <x64dbg>\db\sextant\<name>_<hash>.sxdb

        duint ToFile(duint address) const { return address - base + fileBase; }
        duint ToDebuggee(duint address) const { return address - fileBase + base; }
    };

    bool FileImageBase(const std::string & path, duint & imageBase)
    {
        std::ifstream f(Utf8ToUtf16(path), std::ios::binary);
        IMAGE_DOS_HEADER dos = {};
        if(!f.read(reinterpret_cast<char*>(&dos), sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE)
            return false;
        f.seekg(dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER));
        WORD magic = 0;
        if(!f.read(reinterpret_cast<char*>(&magic), sizeof(magic)))
            return false;
        if(magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        {
            f.seekg(dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + offsetof(IMAGE_OPTIONAL_HEADER64, ImageBase));
            ULONGLONG value = 0;
            if(!f.read(reinterpret_cast<char*>(&value), sizeof(value)))
                return false;
            imageBase = (duint)value;
            return true;
        }
        if(magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        {
            f.seekg(dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + offsetof(IMAGE_OPTIONAL_HEADER32, ImageBase));
            DWORD value = 0;
            if(!f.read(reinterpret_cast<char*>(&value), sizeof(value)))
                return false;
            imageBase = value;
            return true;
        }
        return false;
    }

    bool SextantModuleAt(duint address, SextantModule & m)
    {
        if(!ModuleFile(address, m.path, m.name))
            return false;
        bool ok = false;
        m.base = DbgEval(("mod.base(" + Hex(address) + ")").c_str(), &ok);
        if(!ok || !FileImageBase(m.path, m.fileBase))
        {
            _plugin_logprintf(LOG_PREFIX "sextant: %s is not a PE file\n", m.path.c_str());
            return false;
        }
        std::wstring folder = X64dbgRoot() + L"\\db";
        CreateDirectoryW(folder.c_str(), nullptr);
        folder += L"\\sextant";
        CreateDirectoryW(folder.c_str(), nullptr);
        // one project per file: the name, and a hash of the path (two modules of the same name elsewhere)
        std::string lower = m.path;
        for(auto & ch : lower)
            ch = (char)tolower((unsigned char)ch);
        char hash[16];
        sprintf_s(hash, "%08x", (unsigned)(std::hash<std::string>()(lower) & 0xffffffff));
        m.project = folder + L"\\" + Utf8ToUtf16(m.name) + L"_" + Utf8ToUtf16(hash) + L".sxdb";
        return true;
    }

    // sextant.exe <command> <file> [arguments] --db <project>, its output in the log
    bool RunSextant(const std::wstring & folder, const std::wstring & command, const SextantModule & m, const std::wstring & arguments)
    {
        const std::wstring commandLine = QuoteArgument(folder + L"\\sextant.exe") + L" " + command + L" " + QuoteArgument(Utf8ToUtf16(m.path)) +
                                         (arguments.empty() ? L"" : L" " + arguments) + L" --db " + QuoteArgument(m.project);
        SetEnvironmentVariableW(L"PYTHONUTF8", L"1");
        const bool ok = RunToLog(commandLine, folder, L"sextant");
        SetEnvironmentVariableW(L"PYTHONUTF8", nullptr);
        return ok;
    }

    // the function that contains address (x64dbg's analysis), else address
    duint FunctionStart(duint address)
    {
        duint start = 0, end = 0;
        if(DbgFunctionGet(address, &start, &end) && start <= address && end >= address)
            return start;
        return address;
    }

    // sextant.open [address]: the module's file in Sextant's window, at address (its C shown)
    bool CbSextantOpen(int argc, char* argv[])
    {
        duint address = 0;
        if(!TargetAddress(argc, argv, 1, address))
            return false;
        auto folder = SextantDir();
        SextantModule m;
        if(folder.empty() || !SextantModuleAt(address, m))
            return false;
        std::wstring commandLine = QuoteArgument(folder + L"\\sextant-gui.exe") + L" " + QuoteArgument(Utf8ToUtf16(m.path)) + L" --db " +
                                   QuoteArgument(m.project) + L" --goto " + Utf8ToUtf16(Hex(m.ToFile(address)));
        STARTUPINFOW si = { sizeof(si) };
        PROCESS_INFORMATION pi = {};
        if(!CreateProcessW(nullptr, &commandLine[0], nullptr, nullptr, FALSE, 0, nullptr, folder.c_str(), &si, &pi))
        {
            _plugin_logprintf(LOG_PREFIX "cannot start Sextant (error %u)\n", GetLastError());
            return false;
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        _plugin_logprintf(LOG_PREFIX "sextant: %s opened at %s (%s in the file), project %s\n", m.name.c_str(), Hex(address).c_str(),
                          Hex(m.ToFile(address)).c_str(), Utf16ToUtf8(m.project).c_str());
        SetResult("$result", pi.dwProcessId);
        return true;
    }

    // sextant.decompile [address]: Sextant's C of the function that contains address (calls' results inside the
    // expressions, the project's structures and names)
    bool CbSextantDecompile(int argc, char* argv[])
    {
        duint address = 0;
        if(!TargetAddress(argc, argv, 1, address))
            return false;
        auto folder = SextantDir();
        SextantModule m;
        if(folder.empty() || !SextantModuleAt(address, m))
            return false;
        const duint start = FunctionStart(address);
        _plugin_logprintf(LOG_PREFIX "sextant: decompiling %s in %s (%s in the file)\n", Hex(start).c_str(), m.name.c_str(),
                          Hex(m.ToFile(start)).c_str());
        const bool ok = RunSextant(folder, L"decompile", m, Utf8ToUtf16(Hex(m.ToFile(start))));
        SetResult("$result", ok ? 1 : 0);
        return ok;
    }

    // sextant.refine [address]: the structures and arrays of the function's pointers recovered (and given to
    // every function they go through, in the project), then its C
    bool CbSextantRefine(int argc, char* argv[])
    {
        duint address = 0;
        if(!TargetAddress(argc, argv, 1, address))
            return false;
        auto folder = SextantDir();
        SextantModule m;
        if(folder.empty() || !SextantModuleAt(address, m))
            return false;
        const duint start = FunctionStart(address);
        _plugin_logprintf(LOG_PREFIX "sextant: recovering the structures of %s in %s\n", Hex(start).c_str(), m.name.c_str());
        const bool ok = RunSextant(folder, L"refine", m, Utf8ToUtf16(Hex(m.ToFile(start))) + L" --show");
        SetResult("$result", ok ? 1 : 0);
        return ok;
    }

    // sextant.names [address]: Sextant's names for the module that contains address: its library signatures
    // applied to the project (sigapply --bundled), then each function it names becomes a label where the
    // debugger has none, its prototype a comment; $result = the labels set
    bool CbSextantNames(int argc, char* argv[])
    {
        duint address = 0;
        if(!TargetAddress(argc, argv, 1, address))
            return false;
        auto folder = SextantDir();
        SextantModule m;
        if(folder.empty() || !SextantModuleAt(address, m))
            return false;
        _plugin_logprintf(LOG_PREFIX "sextant: library signatures of %s\n", m.name.c_str());
        RunSextant(folder, L"sigapply", m, L"--bundled");
        const std::wstring json = Utf8ToUtf16(TempDir(L"sextant")) + L"\\functions_" + std::to_wstring(GetCurrentProcessId()) + L".json";
        DeleteFileW(json.c_str());
        const std::wstring commandLine = L"cmd /c \"" + QuoteArgument(folder + L"\\sextant.exe") + L" functions " + QuoteArgument(Utf8ToUtf16(m.path)) +
                                         L" --json --db " + QuoteArgument(m.project) + L" > " + QuoteArgument(json) + L"\"";
        SetEnvironmentVariableW(L"PYTHONUTF8", L"1");
        RunToLog(commandLine, folder, L"sextant");
        SetEnvironmentVariableW(L"PYTHONUTF8", nullptr);
        json_t* root = ReadJson(Utf16ToUtf8(json));
        DeleteFileW(json.c_str());
        if(!root)
        {
            _plugin_logputs(LOG_PREFIX "sextant gave no function list");
            SetResult("$result", 0);
            return false;
        }
        size_t index, labels = 0, comments = 0, named = 0;
        json_t* function;
        json_array_foreach(json_object_get(root, "functions"), index, function)
        {
            if(!json_is_true(json_object_get(function, "named")))
                continue;
            named++;
            const char* name = json_string_value(json_object_get(function, "name"));
            const duint at = m.ToDebuggee((duint)json_integer_value(json_object_get(function, "address")));
            // a label where the debugger has none (one Sextant set earlier counts: the command can be run again)
            char existing[MAX_LABEL_SIZE] = "";
            if(name && (DbgGetLabelAt(at, SEG_DEFAULT, existing) ? strcmp(existing, name) == 0 : DbgSetLabelAt(at, name)))
                labels++;
            const char* prototype = json_string_value(json_object_get(function, "prototype"));
            char comment[MAX_COMMENT_SIZE] = "";
            if(prototype && (DbgGetCommentAt(at, comment) ? strcmp(comment, prototype) == 0 : DbgSetCommentAt(at, prototype)))
                comments++;
        }
        json_decref(root);
        GuiUpdateAllViews();
        _plugin_logprintf(LOG_PREFIX "sextant: %zu functions named in %s, %zu labels and %zu prototype comments from Sextant (project %s)\n", named,
                          m.name.c_str(), labels, comments, Utf16ToUtf8(m.project).c_str());
        SetResult("$result", labels);
        return true;
    }

    // sextant.setup: Sextant's pack of library signatures downloaded (sextant sigupdate)
    bool CbSextantSetup(int, char* [])
    {
        auto folder = SextantDir();
        if(folder.empty())
            return false;
        SetEnvironmentVariableW(L"PYTHONUTF8", L"1");
        const bool ok = RunToLog(QuoteArgument(folder + L"\\sextant.exe") + L" sigupdate", folder, L"sextant");
        SetEnvironmentVariableW(L"PYTHONUTF8", nullptr);
        return ok;
    }

    // ---------------------------------------------------------------------------------- DiE-Helper ---
    // DiE-Helper (https://github.com/Zeyfrost/DiE-Helper): Detect It Easy with a Packing analysis (verdict, ranked
    // indicators, original-entry-point candidates, unpacking hints). die\ in a release (its build: die.exe,
    // diec.exe, Qt 6, the signature database), ..\die-helper\release\die_win64_qt6 for a development build (the
    // submodule, after its build). Static: it reads files, never runs them. The commands work on the module's file,
    // or with "memory" on the module image read from memory (what the debuggee holds now: unpacked, decrypted...).
    std::wstring DieDir()
    {
        auto folder = FindFolder({ L"die", L"..\\die-helper\\release\\die_win64_qt6" }, L"diec.exe");
        if(folder.empty())
            _plugin_logputs(LOG_PREFIX "DiE-Helper not found: extract Fathom_<version>_die.zip into the release folder (die\\diec.exe)");
        return folder;
    }

    struct DieTarget
    {
        std::string file;           // what DiE reads: the module's file, or its image read from memory
        std::string name;
        duint base = 0;             // where the module is loaded
        duint fileBase = 0;         // the image base in that file (DiE's addresses)
        bool memory = false;

        duint ToDebuggee(duint address) const { return address - fileBase + base; }
    };

    // [address][, memory]
    bool DieTargetOf(int argc, char* argv[], DieTarget & t)
    {
        int index = 1;
        if(argc > 1 && _stricmp(argv[argc - 1], "memory") == 0)
        {
            t.memory = true;
            argc--;
        }
        duint address = 0;
        if(!TargetAddress(argc, argv, index, address))
            return false;
        if(t.memory)
        {
            WORD machine = 0;
            if(!DumpModule(address, L"die", t.file, t.base, t.name, machine))
                return false;
        }
        else
        {
            if(!ModuleFile(address, t.file, t.name))
                return false;
            bool ok = false;
            t.base = DbgEval(("mod.base(" + Hex(address) + ")").c_str(), &ok);
        }
        if(!FileImageBase(t.file, t.fileBase))
            t.fileBase = t.base;    // not a PE: no address to translate
        return true;
    }

    // diec.exe <arguments> <file>, its JSON output read back
    json_t* RunDiec(const std::wstring & folder, const std::wstring & arguments, const DieTarget & t)
    {
        const std::wstring json = Utf8ToUtf16(TempDir(L"die")) + L"\\diec_" + std::to_wstring(GetCurrentProcessId()) + L".json";
        DeleteFileW(json.c_str());
        RunToLog(L"cmd /c \"" + QuoteArgument(folder + L"\\diec.exe") + L" " + arguments + L" " + QuoteArgument(Utf8ToUtf16(t.file)) + L" > " +
                 QuoteArgument(json) + L"\"", folder, L"diec");
        json_t* root = ReadJson(Utf16ToUtf8(json));
        DeleteFileW(json.c_str());
        if(!root)
            _plugin_logputs(LOG_PREFIX "DiE gave no result");
        return root;
    }

    // every detection of diec's JSON ("detects", then "values" for each file part, nested for files inside files)
    void DieDetections(json_t* node, std::vector<std::string> & out)
    {
        const char* text = json_string_value(json_object_get(node, "string"));
        if(text)
            out.push_back(text);
        for(const char* key : { "detects", "values" })
        {
            size_t index;
            json_t* child;
            json_array_foreach(json_object_get(node, key), index, child)
                DieDetections(child, out);
        }
    }

    const char* DieWhere(const DieTarget & t)
    {
        return t.memory ? "image read from memory" : "file";
    }

    // die.scan [address][, memory]: DiE's detections (compiler, linker, packer, protector...) for the module;
    // $result = how many
    bool CbDieScan(int argc, char* argv[])
    {
        DieTarget t;
        auto folder = DieDir();
        if(folder.empty() || !DieTargetOf(argc, argv, t))
            return false;
        _plugin_logprintf(LOG_PREFIX "die: scanning %s (%s: %s)\n", t.name.c_str(), DieWhere(t), t.file.c_str());
        json_t* root = RunDiec(folder, L"-j", t);
        if(!root)
        {
            SetResult("$result", 0);
            return false;
        }
        std::vector<std::string> detections;
        DieDetections(root, detections);
        json_decref(root);
        for(auto & d : detections)
            _plugin_logprintf("  %s\n", d.c_str());
        if(detections.empty())
            _plugin_logputs("  nothing detected");
        SetResult("$result", detections.size());
        return true;
    }

    // die.packing [address][, memory]: DiE-Helper's analysis of the module: the verdict and its scores, the ranked
    // indicators, the original-entry-point candidates of its static OEP finder (translated to the debuggee's
    // addresses, and commented there) and the unpacking hint for the packer found; $result = the packing score
    // (0 - 100)
    bool CbDiePacking(int argc, char* argv[])
    {
        DieTarget t;
        auto folder = DieDir();
        if(folder.empty() || !DieTargetOf(argc, argv, t))
            return false;
        _plugin_logprintf(LOG_PREFIX "die: packing analysis of %s (%s: %s)\n", t.name.c_str(), DieWhere(t), t.file.c_str());
        json_t* root = RunDiec(folder, L"--helper", t);
        if(!root)
        {
            SetResult("$result", 0);
            return false;
        }
        json_t* verdict = json_object_get(root, "verdict");
        const char* summary = json_string_value(json_object_get(verdict, "summary"));
        const long long packing = json_integer_value(json_object_get(verdict, "packingScore"));
        const long long obfuscation = json_integer_value(json_object_get(verdict, "obfuscationScore"));
        _plugin_logprintf("verdict: %s (packing %lld/100, obfuscation and anti-analysis %lld/100)\n", summary ? summary : "?", packing,
                          obfuscation);
        size_t index;
        json_t* item;
        json_array_foreach(json_object_get(root, "detections"), index, item)
        {
            const char* title = json_string_value(json_object_get(item, "title"));
            if(title)
                _plugin_logprintf("  detection: %s\n", title);
        }
        // the indicators, strongest first (the neutral facts left out); an address is translated to the debuggee's
        size_t shown = 0;
        json_array_foreach(json_object_get(root, "indicators"), index, item)
        {
            const char* category = json_string_value(json_object_get(item, "category"));
            if(!category || _stricmp(category, "Info") == 0 || shown >= 12)
                continue;
            shown++;
            const char* title = json_string_value(json_object_get(item, "title"));
            const char* details = json_string_value(json_object_get(item, "details"));
            const char* address = json_string_value(json_object_get(item, "address"));
            std::string where;
            if(address)
                where = " at " + Hex(t.ToDebuggee((duint)strtoull(address, nullptr, 16)));
            _plugin_logprintf("  [%s, %s] %s%s: %s\n", category, json_string_value(json_object_get(item, "severity")),
                              title ? title : "?", where.c_str(), details ? details : "");
        }
        // the tables: OEP candidates, unpacking hint
        size_t candidates = 0;
        json_array_foreach(json_object_get(root, "extras"), index, item)
        {
            const char* title = json_string_value(json_object_get(item, "title"));
            json_t* rows = json_object_get(item, "rows");
            if(!title)
                continue;
            size_t r;
            json_t* row;
            if(strcmp(title, "OEP candidates") == 0)
            {
                json_array_foreach(rows, r, row)
                {
                    const char* va = json_string_value(json_array_get(row, 0));
                    const char* rule = json_string_value(json_array_get(row, 3));
                    const char* confidence = json_string_value(json_array_get(row, 4));
                    const char* details = json_string_value(json_array_get(row, 5));
                    if(!va)
                        continue;
                    const duint at = t.ToDebuggee((duint)strtoull(va, nullptr, 16));
                    const int percent = confidence ? atoi(confidence) : 0;
                    _plugin_logprintf("  OEP candidate %s (%s in the file): %s, %d%%%s%s\n", Hex(at).c_str(), va, rule ? rule : "?", percent,
                                      details && *details ? ", " : "", details ? details : "");
                    if(percent >= 50)
                    {
                        char comment[MAX_COMMENT_SIZE];
                        sprintf_s(comment, "DiE: OEP candidate (%s, %d%%)", rule ? rule : "?", percent);
                        DbgSetCommentAt(at, comment);
                    }
                    candidates++;
                }
            }
            else if(strcmp(title, "Unpacking hint") == 0)
            {
                _plugin_logputs("how to unpack:");
                json_array_foreach(rows, r, row)
                {
                    const char* field = json_string_value(json_array_get(row, 0));
                    const char* value = json_string_value(json_array_get(row, 1));
                    if(field && value && *value)
                        _plugin_logprintf("  %s: %s\n", field, value);
                }
            }
        }
        json_decref(root);
        if(candidates)
            GuiUpdateAllViews();
        _plugin_logprintf(LOG_PREFIX "die: %s: packing %lld/100, %zu OEP candidate(s)\n", t.name.c_str(), packing, candidates);
        SetResult("$result", (duint)packing);
        return true;
    }

    // die.open [address][, memory]: the module (its file, or its image read from memory) in DiE-Helper's window
    bool CbDieOpen(int argc, char* argv[])
    {
        DieTarget t;
        auto folder = DieDir();
        if(folder.empty() || !DieTargetOf(argc, argv, t))
            return false;
        std::wstring commandLine = QuoteArgument(folder + L"\\die.exe") + L" " + QuoteArgument(Utf8ToUtf16(t.file));
        STARTUPINFOW si = { sizeof(si) };
        PROCESS_INFORMATION pi = {};
        if(!CreateProcessW(nullptr, &commandLine[0], nullptr, nullptr, FALSE, 0, nullptr, folder.c_str(), &si, &pi))
        {
            _plugin_logprintf(LOG_PREFIX "cannot start DiE-Helper (error %u)\n", GetLastError());
            return false;
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        _plugin_logprintf(LOG_PREFIX "die: %s opened in DiE-Helper (%s: %s)\n", t.name.c_str(), DieWhere(t), t.file.c_str());
        SetResult("$result", pi.dwProcessId);
        return true;
    }

    // die.update: DiE's signature database updated (diec --update)
    bool CbDieUpdate(int, char* [])
    {
        auto folder = DieDir();
        if(folder.empty())
            return false;
        return RunToLog(QuoteArgument(folder + L"\\diec.exe") + L" --update", folder, L"diec");
    }

    // -------------------------------------------------------------------------------------- remill ---
    // remill.lift [address[, size]]: the function at address (x64dbg's analysis gives its end, else size
    // bytes, default 0x400) read from memory and lifted to LLVM IR by remill (remill\remill-lift-17.exe and
    // its semantics). The IR in the log and in %TEMP%\Fathom\remill\<address>.ll; $result = its lines
    bool CbRemillLift(int argc, char* argv[])
    {
        duint address = 0;
        if(!TargetAddress(argc, argv, 1, address))
            return false;
        duint size = 0;
        if(argc > 2 && !EvalArgument(argv[2], size))
            return false;
        auto tools = FindFolder({ L"remill", L"..\\remill\\dist" }, L"remill-lift-17.exe");
        if(tools.empty())
        {
            _plugin_logputs(LOG_PREFIX "remill-lift-17.exe not found (remill\\ of the release)");
            return false;
        }
        duint start = 0, end = 0;
        if(!size && DbgFunctionGet(address, &start, &end) && start <= address && end > start)
        {
            address = start;
            size = end - start + 1;
        }
        if(!size)
            size = 0x400;
        if(size > 0x100000)
        {
            _plugin_logprintf(LOG_PREFIX "remill.lift: %s bytes is too much\n", Hex(size).c_str());
            return false;
        }
        std::vector<uint8_t> code((size_t)size);
        duint got = 0;
        for(; got < size; got += 0x100)
            if(!DbgMemRead(address + got, code.data() + got, (duint)std::min<duint>(0x100, size - got)))
                break;
        code.resize((size_t)std::min<duint>(got, size));
        if(code.empty())
        {
            _plugin_logprintf(LOG_PREFIX "remill.lift: no readable code at %s\n", Hex(address).c_str());
            return false;
        }
        std::string hex;
        static const char digits[] = "0123456789ABCDEF";
        for(auto b : code)
        {
            hex.push_back(digits[b >> 4]);
            hex.push_back(digits[b & 15]);
        }
        const auto out = TempDir(L"remill") + "\\" + Hex(address) + ".ll";
        DeleteFileW(Utf8ToUtf16(out).c_str());
#ifdef _WIN64
        const wchar_t* arch = L"amd64_avx";
#else
        const wchar_t* arch = L"x86_avx";
#endif
        std::wstring commandLine = QuoteArgument(tools + L"\\remill-lift-17.exe") + L" --arch " + arch + L" --os windows --address " +
                                   Utf8ToUtf16(Hex(address)) + L" --entry_address " + Utf8ToUtf16(Hex(address)) + L" --bytes " +
                                   Utf8ToUtf16(hex) + L" --ir_out " + QuoteArgument(Utf8ToUtf16(out));
        _plugin_logprintf(LOG_PREFIX "remill: %zu bytes at %s lifted to LLVM IR (%s)\n", code.size(), Hex(address).c_str(), Utf16ToUtf8(arch).c_str());
        RunToLog(commandLine, tools, L"remill-lift-17.exe");
        std::ifstream ir(Utf8ToUtf16(out));
        if(!ir)
        {
            _plugin_logputs(LOG_PREFIX "remill gave no IR (see above)");
            SetResult("$result", 0);
            return false;
        }
        std::string line;
        size_t lines = 0;
        while(std::getline(ir, line))
        {
            _plugin_logprintf("%s\n", line.c_str());
            lines++;
        }
        _plugin_logprintf(LOG_PREFIX "%zu lines of LLVM IR: %s\n", lines, out.c_str());
        SetResult("$result", lines);
        return true;
    }

    // --------------------------------------------------------------------------------------- rev.ng ---
    // rev.ng built for Windows (revng\): its Python (bin\python.exe) runs its command line (bin\revng)
    bool RunRevng(const std::wstring & revng, const std::wstring & arguments, const std::wstring & folder)
    {
        const std::wstring commandLine = QuoteArgument(revng + L"\\bin\\python.exe") + L" -X utf8 " + QuoteArgument(revng + L"\\bin\\revng") +
                                         L" " + arguments;
        // its bin\ first on the PATH of the child (its DLLs; psycopg loads libpq by name), then restored
        std::wstring previous;
        DWORD length = GetEnvironmentVariableW(L"PATH", nullptr, 0);
        if(length)
        {
            previous.resize(length);
            previous.resize(GetEnvironmentVariableW(L"PATH", &previous[0], length));
        }
        SetEnvironmentVariableW(L"PATH", (revng + L"\\bin;" + previous).c_str());
        const bool ok = RunToLog(commandLine, folder, L"revng");
        SetEnvironmentVariableW(L"PATH", length ? previous.c_str() : nullptr);
        return ok;
    }

    // revng.decompile [address]: the function that contains address (default: the selection, else cip), decompiled
    // to C by rev.ng. Its module is read from memory (as for novmp), rev.ng's project of it is created once
    // (revng project init: the initial auto-analysis of the whole module) in %TEMP%\Fathom\revng\<module>_<base>,
    // then the emit-c artifact of the function, without its markup. The C in the log and in <address>.c next to
    // the project; $result = its lines
    bool CbRevngDecompile(int argc, char* argv[])
    {
        duint address = 0;
        if(!TargetAddress(argc, argv, 1, address))
            return false;
        auto revng = FindFolder({ L"revng", L"..\\revng\\dist" }, L"bin\\revng");
        if(revng.empty())
        {
            _plugin_logputs(LOG_PREFIX "rev.ng not found (revng\\ of the release, or revng\\dist: revng\\build.ps1)");
            return false;
        }
        duint start = 0, end = 0;
        if(DbgFunctionGet(address, &start, &end) && start <= address && end >= address)
            address = start;
        std::string file, name;
        duint base = 0;
        WORD machine = 0;
        if(!DumpModule(address, L"revng", file, base, name, machine))
            return false;
        const auto slash = file.find_last_of('\\');
        const std::wstring project = Utf8ToUtf16(file.substr(0, slash));
        const std::wstring fileName = Utf8ToUtf16(file.substr(slash + 1));
        const bool x64 = machine == IMAGE_FILE_MACHINE_AMD64;
        if(!x64 && machine != IMAGE_FILE_MACHINE_I386)
        {
            _plugin_logprintf(LOG_PREFIX "rev.ng: %s is not an x86 / x64 module\n", name.c_str());
            return false;
        }
        // the project: once per module image (the initial auto-analysis takes a while on a large module)
        if(GetFileAttributesW((project + L"\\revng.yml").c_str()) == INVALID_FILE_ATTRIBUTES)
        {
            _plugin_logprintf(LOG_PREFIX "rev.ng: analysis of %s (read from memory at %s), once: %s\n", name.c_str(), Hex(base).c_str(),
                              Utf16ToUtf8(project).c_str());
            if(!RunRevng(revng, L"project init " + QuoteArgument(fileName), project) ||
                    GetFileAttributesW((project + L"\\revng.yml").c_str()) == INVALID_FILE_ATTRIBUTES)
            {
                _plugin_logputs(LOG_PREFIX "rev.ng could not analyze the module (see above)");
                SetResult("$result", 0);
                return false;
            }
        }
        char key[64];
        sprintf_s(key, "0x%llx:%s", (unsigned long long)address, x64 ? "Code_x86_64" : "Code_x86");
        const std::wstring ptml = project + L"\\" + Utf8ToUtf16(Hex(address)) + L".ptml";
        const std::wstring c = project + L"\\" + Utf8ToUtf16(Hex(address)) + L".c";
        DeleteFileW(ptml.c_str());
        DeleteFileW(c.c_str());
        _plugin_logprintf(LOG_PREFIX "rev.ng: decompiling %s\n", key);
        if(!RunRevng(revng, L"project artifact emit-c " + Utf8ToUtf16(key) + L" -o " + QuoteArgument(ptml), project) ||
                !RunRevng(revng, L"ptml -p -o " + QuoteArgument(c) + L" " + QuoteArgument(ptml), project))
        {
            _plugin_logprintf(LOG_PREFIX "rev.ng gave no C for %s (is it the entry of a function rev.ng found?)\n", key);
            SetResult("$result", 0);
            return false;
        }
        std::ifstream source(c);
        std::string line;
        size_t lines = 0;
        while(std::getline(source, line))
        {
            _plugin_logprintf("%s\n", line.c_str());
            lines++;
        }
        _plugin_logprintf(LOG_PREFIX "%zu lines of C: %s\n", lines, Utf16ToUtf8(c).c_str());
        SetResult("$result", lines);
        return lines != 0;
    }

    // ---------------------------------------------------------------------------------------- angr ---
    bool CbAngrSymbolic(int argc, char* argv[])
    {
        if(argc < 3)
        {
            gSymbolic.clear();
            _plugin_logputs(LOG_PREFIX "angr: no symbolic memory");
            return true;
        }
        Range range = {};
        if(!EvalArgument(argv[1], range.address) || !EvalArgument(argv[2], range.size))
            return false;
        gSymbolic.push_back(range);
        _plugin_logprintf(LOG_PREFIX "angr: %llu bytes at %s symbolic (%zu ranges)\n", (unsigned long long)range.size, Hex(range.address).c_str(), gSymbolic.size());
        return true;
    }

    bool CbAngrExplore(int argc, char* argv[])
    {
        if(argc < 2)
        {
            _plugin_logputs(LOG_PREFIX "angr.explore find[, avoid ...]");
            return false;
        }
        duint find = 0;
        if(!EvalArgument(argv[1], find))
            return false;
        std::wstring arguments = L"explore %DUMP% --thread " + std::to_wstring(DbgGetThreadId()) + L" --find " + Utf8ToUtf16(Hex(find));
        for(int i = 2; i < argc; i++)
        {
            duint avoid = 0;
            if(!EvalArgument(argv[i], avoid))
                return false;
            arguments += L" --avoid " + Utf8ToUtf16(Hex(avoid));
        }
        for(auto & range : gSymbolic)
            arguments += L" --symbolic " + Utf8ToUtf16(Hex(range.address) + ":" + Hex(range.size));
        json_t* root = RunAnalysis(L"fathom_angr.py", arguments);
        bool found = false;
        gSolution.clear();
        if(root)
        {
            found = json_is_true(json_object_get(root, "found"));
            json_t* solution = json_object_get(root, "solution");
            size_t index;
            json_t* item;
            json_array_foreach(solution, index, item)
            {
                const char* address = json_string_value(json_object_get(item, "address"));
                const char* bytes = json_string_value(json_object_get(item, "bytes"));
                if(address && bytes)
                    gSolution.emplace_back((duint)strtoull(address, nullptr, 16), bytes);
            }
            json_decref(root);
        }
        SetResult("$result", found ? 1 : 0);
        return root != nullptr;
    }

    bool CbAngrApply(int, char* [])
    {
        if(gSolution.empty())
        {
            _plugin_logputs(LOG_PREFIX "angr.apply: no input found (angr.explore first)");
            return false;
        }
        size_t written = 0;
        for(auto & s : gSolution)
        {
            std::vector<uint8_t> data;
            for(size_t i = 0; i + 1 < s.second.size(); i += 2)
                data.push_back((uint8_t)strtoul(s.second.substr(i, 2).c_str(), nullptr, 16));
            if(DbgMemWrite(s.first, data.data(), data.size()))
                written += data.size();
        }
        GuiUpdateAllViews();
        _plugin_logprintf(LOG_PREFIX "angr: %zu bytes of the input written into the debuggee\n", written);
        SetResult("$result", written);
        return true;
    }

    // --------------------------------------------------------------------------------------- miasm ---
    bool Miasm(int argc, char* argv[], bool symbolic)
    {
        duint address = 0;
        if(!TargetAddress(argc, argv, 1, address))
            return false;
        std::wstring arguments = std::wstring(symbolic ? L"symb" : L"ir") + L" %DUMP% " + Utf8ToUtf16(Hex(address)) + L" --arch " + Arch();
        if(symbolic && argc > 2)
        {
            duint end = 0;
            if(!EvalArgument(argv[2], end))
                return false;
            arguments += L" --end " + Utf8ToUtf16(Hex(end));
        }
        json_t* root = RunAnalysis(L"fathom_miasm.py", arguments);
        if(!root)
            return false;
        const bool ok = json_is_true(json_object_get(root, "ok"));
        SetResult("$result", (duint)json_integer_value(json_object_get(root, symbolic ? "changed" : "blocks")));
        json_decref(root);
        return ok;
    }

    bool CbMiasmIr(int argc, char* argv[]) { return Miasm(argc, argv, false); }
    bool CbMiasmSymb(int argc, char* argv[]) { return Miasm(argc, argv, true); }

    bool CbAnalysisSetup(int, char* [])
    {
        auto folder = AnalysisDir();
        auto python = FindPython();
        if(folder.empty() || python.empty())
        {
            _plugin_logputs(LOG_PREFIX "analysis.setup needs Python on the PATH and the analysis\\ folder");
            return false;
        }
        // --user outside a virtual environment, as emu.setup does
        const bool venv = GetEnvironmentVariableW(L"VIRTUAL_ENV", nullptr, 0) != 0;
        std::wstring commandLine = QuoteArgument(python) + L" -m pip install " + (venv ? L"" : L"--user ") + L"-r " + QuoteArgument(folder + L"\\requirements.txt");
        return RunToLog(commandLine, folder, L"pip");
    }

    void CbDebuggeeStopped(CBTYPE, void*)
    {
        gSymbolic.clear();
        gSolution.clear();
    }
}

void ToolsRegister(int pluginHandle)
{
    _plugin_registercommand(pluginHandle, "novmp", CbNoVmp, true);
    _plugin_registercommand(pluginHandle, "binja", CbBinja, true);
    _plugin_registercommand(pluginHandle, "vmpeel.scan", CbVmpeelScan, true);
    _plugin_registercommand(pluginHandle, "vmpeel.devirt", CbVmpeelDevirt, true);
    _plugin_registercommand(pluginHandle, "vmpeel.identify", CbVmpeelIdentify, true);
    _plugin_registercommand(pluginHandle, "vmpeel.peel", CbVmpeelPeel, true);
    _plugin_registercommand(pluginHandle, "vmpeel.setup", CbVmpeelSetup, false);
    _plugin_registercommand(pluginHandle, "sextant.open", CbSextantOpen, true);
    _plugin_registercommand(pluginHandle, "sextant.decompile", CbSextantDecompile, true);
    _plugin_registercommand(pluginHandle, "sextant.refine", CbSextantRefine, true);
    _plugin_registercommand(pluginHandle, "sextant.names", CbSextantNames, true);
    _plugin_registercommand(pluginHandle, "sextant.setup", CbSextantSetup, false);
    _plugin_registercommand(pluginHandle, "die.scan", CbDieScan, true);
    _plugin_registercommand(pluginHandle, "die.packing", CbDiePacking, true);
    _plugin_registercommand(pluginHandle, "die.open", CbDieOpen, true);
    _plugin_registercommand(pluginHandle, "die.update", CbDieUpdate, false);
    _plugin_registercommand(pluginHandle, "remill.lift", CbRemillLift, true);
    _plugin_registercommand(pluginHandle, "revng.decompile", CbRevngDecompile, true);
    _plugin_registercommand(pluginHandle, "angr.symbolic", CbAngrSymbolic, true);
    _plugin_registercommand(pluginHandle, "angr.explore", CbAngrExplore, true);
    _plugin_registercommand(pluginHandle, "angr.apply", CbAngrApply, true);
    _plugin_registercommand(pluginHandle, "miasm.ir", CbMiasmIr, true);
    _plugin_registercommand(pluginHandle, "miasm.symb", CbMiasmSymb, true);
    _plugin_registercommand(pluginHandle, "analysis.setup", CbAnalysisSetup, false);
    _plugin_registercallback(pluginHandle, CB_STOPDEBUG, CbDebuggeeStopped);
}
