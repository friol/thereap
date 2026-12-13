// Runtime for the recompiled thereap.exe.
//
// Memory model: the original image is mapped at 0x400000 so that guest
// pointers are real pointers. The guest stack is the real thread stack:
// native functions (Windows, DirectX, the game's DLLs) are entered by
// switching esp to the guest esp, so every calling convention works as-is.
// Guest functions reachable from native code (window procs, thread procs,
// vtables, callbacks) get a 5-byte "call bridge_entry" stub written at
// their original address.
#include <windows.h>
#include <intrin.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <stddef.h>
#include <algorithm>
#include "runtime.h"

static_assert(offsetof(Cpu, eax) == 0 && offsetof(Cpu, ecx) == 4 && offsetof(Cpu, edx) == 8 &&
              offsetof(Cpu, ebx) == 12 && offsetof(Cpu, esp) == 16 && offsetof(Cpu, ebp) == 20 &&
              offsetof(Cpu, esi) == 24 && offsetof(Cpu, edi) == 28 && offsetof(Cpu, host_esp) == 32 &&
              offsetof(Cpu, bridge_host) == 36 && offsetof(Cpu, fret) == 40 && offsetof(Cpu, fret_valid) == 48,
              "Cpu layout is hardcoded in the trampolines");

extern "C" DWORD g_tlsIndex = 0;
static const uint32_t GUEST_STACK_GAP = 4 * 1024 * 1024;   // guest stack region size for a new thread
static FILE* g_log;
static CRITICAL_SECTION g_logLock;

// ---------------------------------------------------------------- logging
void rt_log(const char* fmt, ...)
{
    if (!g_log) return;
    EnterCriticalSection(&g_logLock);
    va_list ap; va_start(ap, fmt);
    vfprintf(g_log, fmt, ap);
    va_end(ap);
    fputc('\n', g_log);
    fflush(g_log);
    LeaveCriticalSection(&g_logLock);
}

void rt_fatal(const char* fmt, ...)
{
    char buf[1024];
    va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    rt_log("FATAL: %s", buf);
    Cpu* c = cpu_current();
    if (c) rt_log("  eax=%08x ecx=%08x edx=%08x ebx=%08x esp=%08x ebp=%08x esi=%08x edi=%08x",
                  c->eax, c->ecx, c->edx, c->ebx, c->esp, c->ebp, c->esi, c->edi);
    if (!getenv("REAP_NO_MSGBOX")) MessageBoxA(NULL, buf, "The Reap - runtime error", MB_OK | MB_ICONERROR);
    ExitProcess(1);
}

// ---------------------------------------------------------------- context
Cpu* cpu_current()
{
    return (Cpu*)__readfsdword(0xE10 + 4 * g_tlsIndex);
}

GuestFn find_function(uint32_t addr)
{
    const FuncEntry* b = g_funcTable;
    const FuncEntry* e = g_funcTable + g_funcCount;
    const FuncEntry* it = std::lower_bound(b, e, addr, [](const FuncEntry& f, uint32_t a) { return f.addr < a; });
    return (it != e && it->addr == addr) ? it->fn : nullptr;
}

// ---------------------------------------------------------------- guest -> native
// fastcall: ecx = Cpu*, edx = target. The guest stack top holds a return
// address slot which is replaced with ret_label.
static __declspec(naked) void __fastcall native_enter(Cpu* c, uint32_t target)
{
    __asm {
        push ebp
        push ebx
        push esi
        push edi
        push dword ptr [ecx + 32]
        mov  [ecx + 32], esp
        mov  eax, edx
        mov  esp, [ecx + 16]
        lea  edx, ret_label
        mov  [esp], edx
        mov  ebx, [ecx + 12]
        mov  ebp, [ecx + 20]
        mov  esi, [ecx + 24]
        mov  edi, [ecx + 28]
        mov  edx, [ecx + 8]
        mov  ecx, [ecx + 4]
        jmp  eax
    ret_label:
        push eax
        mov  eax, g_tlsIndex
        mov  eax, fs:[0E10h + eax * 4]
        mov  [eax + 8], edx
        mov  [eax + 4], ecx
        pop  dword ptr [eax]
        mov  [eax + 12], ebx
        mov  [eax + 20], ebp
        mov  [eax + 24], esi
        mov  [eax + 28], edi
        mov  [eax + 16], esp
        mov  ecx, eax
        fnstsw ax
        test ax, 3800h
        jz   no_fp
        fstp qword ptr [ecx + 40]
        mov  dword ptr [ecx + 48], 1
    no_fp:
        mov  esp, [ecx + 32]
        pop  dword ptr [ecx + 32]
        pop  edi
        pop  esi
        pop  ebx
        pop  ebp
        ret
    }
}

bool trace_enabled()
{
    static int s = -1;
    if (s < 0) s = getenv("REAP_TRACE") != nullptr;
    return s != 0;
}

static inline bool in_text(uint32_t a) { return a >= g_textStart && a < g_textEnd; }

void call_native(Cpu* c, uint32_t target)
{
    if (in_text(target)) {
        GuestFn f = find_function(target);
        if (!f) rt_fatal("call to unknown guest address %08x", target);
        f(c);
        return;
    }
    if (target < 0x10000) rt_fatal("call to invalid address %08x", target);
    c->fret_valid = 0;
    if (trace_enabled()) {
        // diagnostics (REAP_TRACE=1): log calls into ddraw.dll with arguments and result
        static uintptr_t ddBase, ddEnd;
        if (!ddBase) {
            HMODULE m = GetModuleHandleA("ddraw.dll");
            MODULEINFO mi;
            if (m && GetModuleInformation(GetCurrentProcess(), m, &mi, sizeof mi)) {
                ddBase = (uintptr_t)mi.lpBaseOfDll;
                ddEnd = ddBase + mi.SizeOfImage;
            }
        }
        if (target >= ddBase && target < ddEnd) {
            static int count;
            uint32_t a[5];
            for (int i = 0; i < 5; i++) a[i] = M32(c->esp + 4 + 4 * i);
            native_enter(c, target);
            if (count++ < 3000)
                rt_log("ddraw+%05x(%08x %08x %08x %08x %08x) = %08x", (uint32_t)(target - ddBase),
                       a[0], a[1], a[2], a[3], a[4], c->eax);
            if (c->fret_valid) { c->fret_valid = 0; fpush(c, c->fret); }
            return;
        }
    }
    native_enter(c, target);
    if (c->fret_valid) { c->fret_valid = 0; fpush(c, c->fret); }
}

void call_indirect(Cpu* c, uint32_t target) { call_native(c, target); }
void jump_indirect(Cpu* c, uint32_t target) { call_native(c, target); }

void bad_call(Cpu*, uint32_t t) { rt_fatal("call to non-code address %08x", t); }
void bad_jump(Cpu*, uint32_t t) { rt_fatal("jump to non-code address %08x", t); }
void bad_switch(Cpu*, uint32_t at) { rt_fatal("switch index out of range at %08x", at); }
void unsupported(Cpu*, uint32_t at) { rt_fatal("unsupported instruction at %08x", at); }
void fallthrough(Cpu*, uint32_t at) { rt_fatal("execution fell through to %08x", at); }


// ---------------------------------------------------------------- diagnostics
// REAP_TRACE=1: every 3 s log where the main thread is. Host addresses are
// resolved with bin\<config>\TheReapPort.map, guest addresses are return
// addresses of the original code (pushed by the generated calls).
static void sample_thread(DWORD tid, uint32_t hostLo, uint32_t hostHi)
{
    HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!h) return;
    char buf[1024];
    int n = 0;
    if (SuspendThread(h) != (DWORD)-1) {
        CONTEXT ctx;
        ctx.ContextFlags = CONTEXT_FULL;
        if (GetThreadContext(h, &ctx)) {
            n += sprintf_s(buf + n, sizeof buf - n, "watchdog: thread %u eip %08x host", tid, (uint32_t)ctx.Eip);
            // guest frames live above host frames on the same thread stack
            MEMORY_BASIC_INFORMATION mb;
            VirtualQuery((void*)(uintptr_t)ctx.Esp, &mb, sizeof mb);
            uint32_t top = (uint32_t)(uintptr_t)mb.BaseAddress + (uint32_t)mb.RegionSize;
            int hostCount = 0, guestCount = 0;
            char gbuf[512];
            int gn = sprintf_s(gbuf, sizeof gbuf, " | guest");
            for (uint32_t a = ctx.Esp & ~3u; a + 4 <= top && (hostCount < 12 || guestCount < 24); a += 4) {
                uint32_t v = *(uint32_t*)(uintptr_t)a;
                if (v >= hostLo && v < hostHi) {
                    if (hostCount < 12) n += sprintf_s(buf + n, sizeof buf - n, " %08x", v);
                    hostCount++;
                } else if (v > 0x401000 && v < 0x447000) {
                    if (guestCount < 24) gn += sprintf_s(gbuf + gn, sizeof gbuf - gn, " %06x", v);
                    guestCount++;
                }
            }
            n += sprintf_s(buf + n, sizeof buf - n, "%s", gbuf);
        }
        ResumeThread(h);
    }
    CloseHandle(h);
    if (n) rt_log("%s", buf);
}

static DWORD WINAPI watchdog(LPVOID)
{
    HMODULE self = GetModuleHandleA(NULL);
    MODULEINFO mi;
    GetModuleInformation(GetCurrentProcess(), self, &mi, sizeof mi);
    uint32_t hostLo = 0x5B5000 /* end of the guest area */;
    uint32_t hostHi = (uint32_t)(uintptr_t)mi.lpBaseOfDll + mi.SizeOfImage;
    DWORD pid = GetCurrentProcessId(), me = GetCurrentThreadId();
    for (;;) {
        Sleep(3000);
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        THREADENTRY32 te;
        te.dwSize = sizeof te;
        for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te))
            if (te.th32OwnerProcessID == pid && te.th32ThreadID != me) sample_thread(te.th32ThreadID, hostLo, hostHi);
        CloseHandle(snap);
        rt_log("watchdog: ----");
    }
}

// ---------------------------------------------------------------- native -> guest
extern "C" Cpu* __cdecl bridge_get_ctx()
{
    Cpu* c = cpu_current();
    uint32_t sp = (uint32_t)(uintptr_t)_AddressOfReturnAddress();
    if (!c) {
        c = (Cpu*)VirtualAlloc(NULL, sizeof(Cpu), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        c->fcw = 0x027f;
        TlsSetValue(g_tlsIndex, c);
    }
    if (c->host_esp) {
        // nested: continue the host stack below the frames of the pending native call
        c->bridge_host = (c->host_esp - 64) & ~15u;
    } else {
        // first entry on this thread: the guest owns [sp - GAP, sp], host code goes below
        uint32_t target = (sp - GUEST_STACK_GAP) & ~15u;
        for (volatile char* p = (volatile char*)(uintptr_t)(sp & ~4095u); (uint32_t)(uintptr_t)p > target - 65536; p -= 4096)
            (void)*p;
        c->bridge_host = target;
    }
    return c;
}

extern "C" void __cdecl bridge_run(Cpu* c, uint32_t addr)
{
    GuestFn f = find_function(addr);
    if (!f) rt_fatal("native code called unknown guest address %08x", addr);
    uint32_t top0 = c->ftop;
    f(c);
    if (c->ftop == ((top0 - 1) & 7)) {   // guest returned a float in st(0)
        c->fret = ST(0);
        fpop(c);
        c->fret_valid = 1;
    }
}

// Stub at guest address X: "call bridge_entry". [esp] = X + 5.
static __declspec(naked) void bridge_entry()
{
    __asm {
        sub  dword ptr [esp], 5
        push ecx
        push edx
        call bridge_get_ctx
        pop  edx
        pop  ecx
        mov  [eax + 4], ecx
        mov  [eax + 8], edx
        pop  ecx                    // ecx = guest function address
        mov  edx, [esp]             // native return address
        mov  [eax + 16], esp
        mov  [eax + 12], ebx
        mov  [eax + 20], ebp
        mov  [eax + 24], esi
        mov  [eax + 28], edi
        mov  esp, [eax + 36]
        push ebp
        push ebx
        push esi
        push edi
        push edx
        push dword ptr [eax + 32]
        push eax
        push ecx
        push eax
        call bridge_run
        add  esp, 8
        pop  ecx                    // Cpu*
        pop  dword ptr [ecx + 32]
        pop  edx                    // native return address
        pop  edi
        pop  esi
        pop  ebx
        pop  ebp
        cmp  dword ptr [ecx + 48], 0
        je   no_fp
        mov  dword ptr [ecx + 48], 0
        fld  qword ptr [ecx + 40]
    no_fp:
        mov  esp, [ecx + 16]
        mov  eax, [ecx]
        push edx
        mov  edx, [ecx + 8]
        ret
    }
}

// ---------------------------------------------------------------- crash reporting
static LONG CALLBACK crash_handler(EXCEPTION_POINTERS* ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != EXCEPTION_ILLEGAL_INSTRUCTION &&
        code != EXCEPTION_INT_DIVIDE_BY_ZERO && code != EXCEPTION_BREAKPOINT && code != EXCEPTION_PRIV_INSTRUCTION)
        return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT* ctx = ep->ContextRecord;
    if (ctx->Eip >= g_textStart && ctx->Eip < g_textEnd)
        rt_fatal("native code jumped into original code at %08x (a guest function without a stub?)\n"
                 "return address %08x", ctx->Eip, *(uint32_t*)(uintptr_t)ctx->Esp);
    HMODULE mod = NULL;
    char modname[MAX_PATH] = "?";
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)(uintptr_t)ctx->Eip, &mod))
        GetModuleFileNameA(mod, modname, sizeof modname);
    rt_fatal("exception %08x at eip=%08x (%s, +%x) addr=%08x\nesp=%08x ebp=%08x",
             code, ctx->Eip, modname, mod ? ctx->Eip - (DWORD)(uintptr_t)mod : 0,
             (unsigned)ep->ExceptionRecord->ExceptionInformation[1], ctx->Esp, ctx->Ebp);
}

// ---------------------------------------------------------------- loader
// The original image range (0x401000-0x5B5000) is reserved inside this
// executable: it is linked at base 0x400000 and this array is the first
// contribution to its .text section, so it lands exactly at 0x401000.
// (Heaps and stacks would otherwise occupy the range before main runs.)
#define GUEST_AREA_SIZE 0x1B4000
extern "C" unsigned char g_guestArea[];   // src/guest_area.asm

static void map_image()
{
    uint32_t start = g_imageBase + 0x1000;
    if ((uint32_t)(uintptr_t)g_guestArea != start || g_imageBase + g_imageSize > start + GUEST_AREA_SIZE)
        rt_fatal("guest area is at %p instead of %08x: check the linker settings (base address 0x400000)", g_guestArea, start);
    DWORD old;
    if (!VirtualProtect(g_guestArea, GUEST_AREA_SIZE, PAGE_EXECUTE_READWRITE, &old))
        rt_fatal("VirtualProtect failed (%lu)", GetLastError());
    for (unsigned i = 0; i < g_imageSectionCount; i++)
        memcpy((void*)(uintptr_t)g_imageSections[i].va, g_imageSections[i].data, g_imageSections[i].size);
    // The original code bytes stay in place: the game reads some tables
    // stored in .text. Guest functions whose address is taken get a stub.
    uint32_t target = (uint32_t)(uintptr_t)&bridge_entry;
    for (unsigned i = 0; i < g_stubCount; i++) {
        uint8_t* s = (uint8_t*)(uintptr_t)g_stubTable[i];
        s[0] = 0xE8;
        *(uint32_t*)(s + 1) = target - (g_stubTable[i] + 5);
    }
    FlushInstructionCache(GetCurrentProcess(), (void*)(uintptr_t)g_textStart, g_textEnd - g_textStart);
}

static void resolve_imports()
{
    for (unsigned i = 0; i < g_importCount; i++) {
        const ImportEntry& e = g_importTable[i];
        void* addr = override_import(e.dll, e.name);
        if (!addr) {
            HMODULE h = LoadLibraryA(e.dll);
            if (!h) rt_fatal("cannot load %s (error %lu).\nCopy the game files next to this executable.", e.dll, GetLastError());
            addr = (void*)GetProcAddress(h, e.name);
            if (!addr) rt_fatal("%s: missing export %s", e.dll, e.name);
        }
        M32(e.slot) = (uint32_t)(uintptr_t)addr;
    }
}

void apply_data_patches();   // patches.cpp

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int)
{
    // Render at native resolution: the game scales its own image.
    if (!SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2))
        SetProcessDPIAware();
    InitializeCriticalSection(&g_logLock);
    select_game_folder();
    g_log = fopen("reap_port.log", "w");
    check_game_files();
    g_tlsIndex = TlsAlloc();
    if (g_tlsIndex >= 64) rt_fatal("TLS index too high");
    AddVectoredExceptionHandler(1, crash_handler);
    map_image();
    apply_data_patches();
    resolve_imports();
    rt_log("image mapped, %u functions, %u stubs, %u imports", g_funcCount, g_stubCount, g_importCount);
    if (trace_enabled()) {
        CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
    }
    // enter the original entry point (WinMainCRTStartup) through its stub
    ((void (*)())(uintptr_t)g_entryPoint)();
    return 0;
}
