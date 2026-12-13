// Native replacements for some imports of thereap.exe.
// They are written into the guest import table instead of the real
// function, so they are used however the guest calls them.
#include <windows.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include "runtime.h"

// MSVCRT _ftol: converts st(0) to a 64-bit integer (truncating) and pops it.
static __int64 __cdecl ov_ftol()
{
    Cpu* c = cpu_current();
    double v = ST(0);
    fpop(c);
    return (__int64)v;
}

// MSVCRT _CIpow: st(1) ^ st(0), pops both, result in st(0).
// Returning a double leaves it in the real st(0); the trampoline moves it
// onto the emulated stack.
static double __cdecl ov_CIpow()
{
    Cpu* c = cpu_current();
    double y = ST(0); fpop(c);
    double x = ST(0); fpop(c);
    return pow(x, y);
}

// USER32 CreateWindowExA: the windowed mode creates a 320x200 window. On a
// modern display it is enlarged to the biggest integer multiple of the game
// resolution that fits the work area; the game itself stretches its image to
// the client area (see the stretch flag in patches.cpp), and the window can be
// resized or maximized freely.
static HWND g_gameWindow;
static WNDPROC g_gameWndProc;

static RECT monitor_rect()
{
    // diagnostics: REAP_FS_RECT=x,y,w,h puts the "fullscreen" window there
    if (const char* r = getenv("REAP_FS_RECT")) {
        int x, y, w, h;
        if (sscanf_s(r, "%d,%d,%d,%d", &x, &y, &w, &h) == 4) return RECT{ x, y, x + w, y + h };
    }
    MONITORINFO mi = { sizeof mi };
    GetMonitorInfoA(MonitorFromPoint(POINT{ 0, 0 }, MONITOR_DEFAULTTOPRIMARY), &mi);
    return mi.rcMonitor;
}

// fullscreen: hide the mouse pointer over the game, as the DirectX mode did
static LRESULT CALLBACK fullscreen_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (trace_enabled() && (msg == WM_ACTIVATE || msg == WM_ACTIVATEAPP || msg == WM_SHOWWINDOW || msg == WM_SIZE))
        rt_log("fullscreen window: msg %04x wp %08x lp %08x", msg, (uint32_t)wp, (uint32_t)lp);
    if (msg == WM_SETCURSOR && LOWORD(lp) == HTCLIENT) {
        SetCursor(NULL);
        return TRUE;
    }
    return CallWindowProcA(g_gameWndProc, hwnd, msg, wp, lp);
}

static HWND WINAPI ov_CreateWindowExA(DWORD ex, LPCSTR cls, LPCSTR name, DWORD style, int x, int y, int w, int h,
                                      HWND parent, HMENU menu, HINSTANCE inst, LPVOID param)
{
    bool gameWindow = !(style & (WS_POPUP | WS_CHILD)) && (style & WS_THICKFRAME) && w > 0 && h > 0 && w <= 640 && h <= 480;
    if (gameWindow && g_borderlessFullscreen) {
        // fullscreen: a borderless window covering the monitor
        RECT mr = monitor_rect();
        style = (style & WS_VISIBLE) | WS_POPUP;
        ex &= ~(WS_EX_CLIENTEDGE | WS_EX_WINDOWEDGE);
        x = mr.left; y = mr.top; w = mr.right - mr.left; h = mr.bottom - mr.top;
        rt_log("game window: borderless fullscreen %dx%d", w, h);
    } else if (gameWindow) {
        style |= WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX;
        RECT work;
        SystemParametersInfoA(SPI_GETWORKAREA, 0, &work, 0);
        int scale = 1;
        for (int s = 2; s <= 16; s++) {
            RECT r = { 0, 0, w * s, h * s };
            AdjustWindowRectEx(&r, style, FALSE, ex);
            if (r.right - r.left > (work.right - work.left) * 9 / 10 || r.bottom - r.top > (work.bottom - work.top) * 9 / 10) break;
            scale = s;
        }
        RECT r = { 0, 0, w * scale, h * scale };
        AdjustWindowRectEx(&r, style, FALSE, ex);
        w = r.right - r.left;
        h = r.bottom - r.top;
        x = work.left + ((work.right - work.left) - w) / 2;
        y = work.top + ((work.bottom - work.top) - h) / 2;
        rt_log("game window: %dx scale, %dx%d", scale, w, h);
    }
    HWND hwnd = CreateWindowExA(ex, cls, name, style, x, y, w, h, parent, menu, inst, param);
    if (trace_enabled())
        rt_log("CreateWindowExA(ex %08x, style %08x, %d,%d %dx%d) = %p", ex, style, x, y, w, h, (void*)hwnd);
    if (gameWindow) g_gameWindow = hwnd;
    if (gameWindow && hwnd && g_borderlessFullscreen)
        g_gameWndProc = (WNDPROC)SetWindowLongPtrA(hwnd, GWLP_WNDPROC, (LONG_PTR)fullscreen_wndproc);
    return hwnd;
}

// USER32 SetWindowPos: the game sizes its window to get a 320x200 client
// area and re-centers it; keep the enlarged window size, centered.
static BOOL WINAPI ov_SetWindowPos(HWND hwnd, HWND after, int x, int y, int cx, int cy, UINT flags)
{
    if (hwnd && hwnd == g_gameWindow && g_borderlessFullscreen) {
        RECT mr = monitor_rect();
        return SetWindowPos(hwnd, after, mr.left, mr.top, mr.right - mr.left, mr.bottom - mr.top,
                            flags & ~(SWP_NOSIZE | SWP_NOMOVE));
    }
    if (hwnd && hwnd == g_gameWindow) {
        flags |= SWP_NOSIZE;
        if (IsZoomed(hwnd)) flags |= SWP_NOMOVE;
        RECT wr, work;
        GetWindowRect(hwnd, &wr);
        SystemParametersInfoA(SPI_GETWORKAREA, 0, &work, 0);
        x = work.left + ((work.right - work.left) - (wr.right - wr.left)) / 2;
        y = work.top + ((work.bottom - work.top) - (wr.bottom - wr.top)) / 2;
        if (x < work.left) x = work.left;
        if (y < work.top) y = work.top;
    }
    return SetWindowPos(hwnd, after, x, y, cx, cy, flags);
}

// GDI32 StretchBlt: the windowed renderer stretches the 320x200 image over
// the whole client area. In fullscreen keep the 4:3 shape of the original
// fullscreen modes, centered between black bars.
static BOOL WINAPI ov_StretchBlt(HDC dst, int x, int y, int w, int h, HDC src, int sx, int sy, int sw, int sh, DWORD rop)
{
    if (trace_enabled()) {
        static int n;
        if (n++ % 500 == 0)
            rt_log("StretchBlt #%d: window %p (game %p) %d,%d %dx%d <- %d,%d %dx%d, src pixels %06x %06x %06x", n,
                   (void*)WindowFromDC(dst), (void*)g_gameWindow, x, y, w, h, sx, sy, sw, sh,
                   GetPixel(src, sw / 4, sh / 4), GetPixel(src, sw / 2, sh / 2), GetPixel(src, sw * 3 / 4, sh * 3 / 4));
    }
    if (g_borderlessFullscreen && g_gameWindow && WindowFromDC(dst) == g_gameWindow && w > 0 && h > 0) {
        int dw = w, dh = h;
        if (w * 3 > h * 4) dw = h * 4 / 3; else dh = w * 3 / 4;
        int dx = x + (w - dw) / 2, dy = y + (h - dh) / 2;
        if (dx > x) {
            PatBlt(dst, x, y, dx - x, h, BLACKNESS);
            PatBlt(dst, dx + dw, y, x + w - (dx + dw), h, BLACKNESS);
        }
        if (dy > y) {
            PatBlt(dst, x, y, w, dy - y, BLACKNESS);
            PatBlt(dst, x, dy + dh, w, y + h - (dy + dh), BLACKNESS);
        }
        return StretchBlt(dst, dx, dy, dw, dh, src, sx, sy, sw, sh, rop);
    }
    return StretchBlt(dst, x, y, w, h, src, sx, sy, sw, sh, rop);
}

// ---------------------------------------------------------------- audio
// The game plays through MIDAS 1.1 (midas11.dll) on DirectSound, polled by the
// game: its music thread calls MIDASpoll about every 75 ms, and only then does
// MIDAS mix and write to the DirectSound buffer. With the DirectSound
// emulation of current Windows versions this leaves gaps that are heard as
// clicks. A helper thread now also calls MIDASpoll every 10 ms (REAP_AUDIO_POLL=0
// turns it off); all polls are serialized. For tests, the environment variables
// REAP_DSOUND_MODE, REAP_DSOUND_BUFLEN and REAP_MIXRATE override MIDAS options.
typedef BOOL (WINAPI* MidasFn0)();
typedef BOOL (WINAPI* MidasSetOptionFn)(int, DWORD);
static CRITICAL_SECTION g_midasLock;
static bool g_midasPolling;            // between the first poll and MIDASclose

static FARPROC midas_proc(const char* name)
{
    static HMODULE m;
    if (!m) m = GetModuleHandleA("midas11.dll");
    return m ? GetProcAddress(m, name) : NULL;
}

static DWORD WINAPI midas_poll_thread(LPVOID)
{
    MidasFn0 poll = (MidasFn0)midas_proc("_MIDASpoll@0");
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    for (;;) {
        Sleep(10);
        EnterCriticalSection(&g_midasLock);
        if (g_midasPolling) poll();
        LeaveCriticalSection(&g_midasLock);
    }
}

static BOOL WINAPI ov_MIDASpoll()
{
    static bool started;
    if (!started) {
        started = true;
        InitializeCriticalSection(&g_midasLock);
        const char* e = getenv("REAP_AUDIO_POLL");
        if (!e || atoi(e) != 0) {
            CreateThread(NULL, 0, midas_poll_thread, NULL, 0, NULL);
            rt_log("audio: MIDAS polled every 10 ms");
        }
    }
    EnterCriticalSection(&g_midasLock);
    g_midasPolling = true;
    BOOL r = ((MidasFn0)midas_proc("_MIDASpoll@0"))();
    LeaveCriticalSection(&g_midasLock);
    return r;
}

static BOOL WINAPI ov_MIDASclose()
{
    bool locked = g_midasPolling;
    if (locked) EnterCriticalSection(&g_midasLock);
    g_midasPolling = false;
    BOOL r = ((MidasFn0)midas_proc("_MIDASclose@0"))();
    if (locked) LeaveCriticalSection(&g_midasLock);
    return r;
}

// MIDAS options (midasdll.h of MIDAS 1.1): 1 mixing rate, 2 output mode,
// 3 mixing buffer ms, 5 DirectSound mode (0 off, 1 primary, 2 stream,
// 3 force stream), 6 DirectSound window, 8 DirectSound buffer ms.
static BOOL WINAPI ov_MIDASsetOption(int option, DWORD value)
{
    MidasSetOptionFn set = (MidasSetOptionFn)midas_proc("_MIDASsetOption@8");
    const char* e = NULL;
    if (option == 1) e = getenv("REAP_MIXRATE");
    if (option == 5 && value != 0) e = getenv("REAP_DSOUND_MODE");   // 0 = the game's fallback
    if (e) value = (DWORD)atoi(e);
    if (option == 3)   // the game sets it last, before MIDASinit
        if (const char* b = getenv("REAP_DSOUND_BUFLEN")) {
            set(8, (DWORD)atoi(b));
            rt_log("audio: DirectSound buffer %d ms", atoi(b));
        }
    if (e) rt_log("audio: MIDAS option %d = %u", option, value);
    return set(option, value);
}

struct Override { const char* dll; const char* name; void* fn; };
static const Override g_overrides[] = {
    { "MSVCRT.dll", "_ftol", (void*)&ov_ftol },
    { "MSVCRT.dll", "_CIpow", (void*)&ov_CIpow },
    { "USER32.dll", "CreateWindowExA", (void*)&ov_CreateWindowExA },
    { "USER32.dll", "SetWindowPos", (void*)&ov_SetWindowPos },
    { "GDI32.dll", "StretchBlt", (void*)&ov_StretchBlt },
    { "midas11.dll", "_MIDASpoll@0", (void*)&ov_MIDASpoll },
    { "midas11.dll", "_MIDASclose@0", (void*)&ov_MIDASclose },
    { "midas11.dll", "_MIDASsetOption@8", (void*)&ov_MIDASsetOption },
};

void* override_import(const char* dll, const char* name)
{
    for (const Override& o : g_overrides)
        if (!_stricmp(o.dll, dll) && !strcmp(o.name, name)) return o.fn;
    return nullptr;
}
