"""memimage: the native memory-image engine (`hre memextract --engine native`) and its building blocks.

carve            END TO END (assembles the bricks below): physical image -> per-process minidump loadable
                 by Dumpulator, pure user mode (no driver, no MemProcFS, no vmm.dll); carve_process_minidump
                 (+ CLI `python -I carve.py`); the dump is written in streaming mode then reloaded.
carvecheck       validation of carve + the streaming writer on synthetic PAGEDU64 / raw images (no real image).
minidump_writer  writes a user-mode x64 minidump that Dumpulator loads, from a plain in-memory
                 description (modules, threads, memory regions, ids); deterministic, struct.pack only;
                 write_minidump(path, image, page_iter=...) streams the bytes (two passes, one chunk in RAM).
roundtrip        validation without a real image: re-emits an existing minidump through the writer,
                 then parses / loads / runs the result.
phys_source      physical memory image readers behind one interface (PhysicalSource: read_phys,
                 page_present, meta, has_user_pages): PAGEDU64, padded raw, ELF core (QEMU); lazy (mmap).
translate        x64 page-table walk (4 KB / 2 MB / 1 GB, transition PTE, PCID mask) and DTB discovery
                 (header, low stub, QEMU note, PML4 self-reference).
physcheck        validation of phys_source + translate on synthetic images (and --image for a real one).
offsets          offline x64 kernel structure offsets (OffsetSet): curated table (19041-19043), else a
                 user-provided XDynStructs JSON, else a clear refusal; build from KUSER_SHARED_DATA.
pdb_offsets      offsets from the kernel PDB (ntkrnlmp.pdb, any x64 build) via dbghelp / ctypes, offline;
                 + RSDS (name / GUID / age) of the ntoskrnl mapped in an image: which PDB to fetch.
offsetcheck      validation of offsets (+ pdb_offsets: dbghelp smoke test on a local PDB, error paths, RSDS
                 of a synthetic ntoskrnl, cross-check 19041 when HRE_TEST_PDB_19041 is set) on synthetic data.
processes        x64 process enumeration: ActiveProcessLinks walk from PsActiveProcessHead (header, else
                 explicit) -> ProcessInfo (pid, name, EPROCESS, CR3, PEB, WoW64); cycle / cap / absent
                 page guards; find_process by pid / name. No VAD, module or thread walk.
proccheck        validation of processes on a synthetic process list (no real image).
modules          user module list of ONE process: PEB.Ldr -> InLoadOrderModuleList (under the process CR3)
                 -> ModuleInfo (base, size, name, full name, PE header bytes); absent header skipped and
                 recorded; ntdll found by name. WoW64: read_wow64_peb (processes) + enumerate_modules32 (PEB32
                 Ldr, 32-bit widths) + merge_wow64_modules (64-bit ntdll last, for Dumpulator).
memmap           user memory map of ONE process: VAD tree (EPROCESS.VadRoot) -> Region (state / type /
                 protect / allocation base, MEM_* / PAGE_* of minidump_writer) + present pages of the page
                 tables -> lazy PageIter (va, bytes); every module base starts a reservation. VAD protection
                 from the 19041 _MMVAD_FLAGS layout (HYPOTHESIS), else defaults. No thread here.
modmemcheck      validation of modules + memmap on a synthetic process (no real image), down to a minidump
                 written by minidump_writer and loaded by Dumpulator.
threads          threads of ONE process: EPROCESS.ThreadListHead -> ETHREAD (kernel DTB) -> ThreadInfo (tid,
                 ETHREAD, TEB, CONTEXT AMD64 0x4D0 rebuilt from the KTRAP_FRAME, field mapping ported from
                 wineye; is_user, note); TEB checked under the process CR3; pick_emulatable_thread.
threadcheck      validation of threads on a synthetic process (no real image), down to a minidump that
                 Dumpulator starts from the extracted thread.
"""
from .minidump_writer import write_minidump, minidump_bytes, MinidumpWriterError  # noqa: F401
from .phys_source import (PhysicalSource, PageDumpSource, RawSource, ElfCoreSource, open_image,  # noqa: F401
                          ImageError, NO_USER_PAGES_MSG)
from .translate import translate, read_virtual, discover_dtb  # noqa: F401
from .offsets import (OffsetSet, OffsetError, get_offsets, load_offsets_json, detect_build,  # noqa: F401
                      detect_build_info)
from .pdb_offsets import offsets_from_pdb, pdb_identity, kernel_pdb_info, PdbError  # noqa: F401
from .processes import (ProcessInfo, ProcessList, ProcessError, enumerate_processes,  # noqa: F401
                        find_process, read_wow64_peb)
from .modules import (ModuleInfo, ModuleList, ModuleError, enumerate_modules, enumerate_modules32,  # noqa: F401
                      merge_wow64_modules)
from .memmap import Region, RegionList, PageIter, build_memory_map, user_page_ranges  # noqa: F401
from .threads import (ThreadInfo, ThreadList, ThreadError, enumerate_threads,  # noqa: F401
                      pick_emulatable_thread)
from .carve import carve_process_minidump, CarveError  # noqa: F401,E402
