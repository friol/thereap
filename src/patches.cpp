// Hand-written replacements for functions of the original executable.
// Each one is called exactly like the recompiled function it replaces:
// arguments on the guest stack / in registers, the callee pops its return
// address (and arguments, for stdcall), result in c->eax.
// The list of replaced functions is in tools/replaced.txt.
#include <windows.h>
#include <mmsystem.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include "../gen/funcs.h"
#include "runtime.h"

// Changes to the initial data of the game, applied after the image is mapped.
void apply_data_patches()
{
    // Windowed mode: stretch the game image to the whole client area
    // (a compile-time option of the original, which used a 1:1 BitBlt).
    M8(0x455638) = 1;
}

// 0x4228e0 - called once per frame by the main loop with ecx = number of
// 10 ms ticks elapsed since the previous frame. Stores the game time in
// 1/100 s and jumps to the current state function (pointer at 0x46bef4).
//
// Frame limiter added by the port: the gameplay state runs its logic in a
// "do { step } while (--ticks > 0)" loop, i.e. at least one 10 ms step per
// frame even when no tick has elapsed. On 1997 hardware a frame always took
// more than 10 ms; on a modern PC the game runs at hundreds of frames per
// second and therefore too fast. Making every frame last at least
// MIN_FRAME_US guarantees at least one tick per frame, so the number of
// logic steps matches real time again.
static const LONGLONG MIN_FRAME_US = 11000;

static void limit_frame_rate()
{
    static LARGE_INTEGER freq, last;
    if (!freq.QuadPart) { QueryPerformanceFrequency(&freq); timeBeginPeriod(1); }
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    if (last.QuadPart) {
        LONGLONG target = last.QuadPart + MIN_FRAME_US * freq.QuadPart / 1000000;
        while (now.QuadPart < target) {
            LONGLONG remaining_us = (target - now.QuadPart) * 1000000 / freq.QuadPart;
            if (remaining_us > 2000) Sleep(1);
            QueryPerformanceCounter(&now);
        }
    }
    last = now;
}

void f_4228e0(Cpu* c)
{
    limit_frame_rate();

    // optional diagnostics: set REAP_STATS=1 to log frame statistics
    static int s_stats = -1;
    if (s_stats < 0) s_stats = getenv("REAP_STATS") != nullptr;
    if (s_stats) {
        static DWORD s_start, s_frames, s_ticks;
        DWORD now = timeGetTime();
        if (!s_start) s_start = now;
        s_frames++;
        s_ticks += c->ecx;
        if (now - s_start >= 2000) {
            rt_log("stats: %.1f fps, %.1f ticks/s, state %u fn %08x", s_frames * 1000.0 / (now - s_start),
                   s_ticks * 1000.0 / (now - s_start), M32(0x46bef0), M32(0x46bef4));
            s_start = now; s_frames = s_ticks = 0;
        }
    }

    uint32_t state = M32(0x46bef0);
    if (state <= 4 && state != 3) {
        if (state == 0) { M32(0x46bf30) = 2; M32(0x46bf18) = 0; }
        M32(0x5666ac) = (uint32_t)((int32_t)M32(0x5666a4) / 10);
    }
    jump_indirect(c, M32(0x46bef4));
}

// 0x445d50 - the game's debug printf (cdecl, format + arguments on the stack).
// Empty in the release build; with REAP_TRACE=1 its messages go to the log.
void f_445d50(Cpu* c)
{
    if (trace_enabled()) {
        const char* fmt = (const char*)(uintptr_t)M32(c->esp + 4);
        char buf[512];
        _vsnprintf_s(buf, sizeof buf, _TRUNCATE, fmt, (va_list)(uintptr_t)(c->esp + 8));
        size_t n = strlen(buf);
        while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = 0;
        rt_log("game: %s", buf);
    }
    c->eax = 0;
    c->esp += 4;
}

// 0x445d60 - the game's error report (message pointer in ecx, not always set).
// Empty in the release build; with REAP_TRACE=1 its messages go to the log.
void f_445d60(Cpu* c)
{
    if (trace_enabled()) {
        uint32_t p = c->ecx;
        if (p >= 0x447000 && p < 0x460000) rt_log("game error: %s", (const char*)(uintptr_t)p);
    }
    c->esp += 4;
}

// Video modes. The video mode dialog sets the resolution (0x555b0c) and the
// display type (0x555b10):
//   0x555b0c: 1-3 Scitech Display Doctor (DOS VESA driver), 4-9 DirectX
//             (4 320x200, 5 320x400, 6 640x400, 7 320x240, 8 320x480,
//             9 640x480, all 16 bit), 10 window 320x200, 0 none
//   0x555b10: 0 fullscreen, 1 fullscreen 8 bit, 2 fullscreen TV, 3 window
// The DirectX modes need 8 or 16 bit display modes, which current Windows
// versions no longer offer: the dialog disabled them all, and a fullscreen
// choice left the game without a window. Now the DirectX modes run in a
// borderless window covering the screen (see CreateWindowExA and StretchBlt in
// overrides.cpp), drawing into a buffer of the mode's size like the window mode.
bool g_borderlessFullscreen;

// 0x445630 - was display mode ecx x edx x [esp+4] bits enumerated? (wrapped)
// Used by the dialog to enable the DirectX resolutions and by setGfxMode.
// Current Windows versions only list 32 bit modes: report the 16 bit modes
// of the dialog as present.
void f_445630(Cpu* c)
{
    static const uint32_t sizes[][2] = { { 320, 200 }, { 320, 400 }, { 640, 400 }, { 320, 240 }, { 320, 480 }, { 640, 480 } };
    if (M32(c->esp + 4) == 16)
        for (auto& s : sizes)
            if (c->ecx == s[0] && c->edx == s[1]) {
                c->al = 1;
                c->esp += 8;            // ret 4
                return;
            }
    f_445630_orig(c);
}

// 0x42f9d0 - selectVideoMode (wrapped): shows the dialog or takes the saved
// choice. The mode must be settled here, before the sprite engine (0x42ece4)
// and setGfxMode read it. The choice saved in the configuration is unchanged.
void f_42f9d0(Cpu* c)
{
    f_42f9d0_orig(c);
    uint32_t mode = M32(0x555b0c), type = M32(0x555b10);
    if (mode >= 4 && mode <= 9) {
        rt_log("DirectX mode %u, type %u: using a borderless window", mode, type);
        g_borderlessFullscreen = true;
        if (type != 2) M32(0x555b10) = 0;   // "8 bit" draws with a palette: use 16 bit
    } else if (mode != 10) {
        // fullscreen without a usable resolution: 320x200 like the window mode
        rt_log("fullscreen requested (mode %u, type %u): using a borderless window", mode, type);
        g_borderlessFullscreen = true;
        M32(0x555b0c) = 10;
        M32(0x555b10) = 3;
    }
}

// Opens the display in a window: the code of setGfxMode for the window mode
// (0x4394b0), for any buffer size (0x555af0 x 0x555af8).
static void open_window_display(Cpu* c)
{
    M8(0x556128) = 1;                       // window display
    M8(0x556118) = 0;                       // DirectX display
    M8(0x556120) = 0;
    PUSH(0); f_4303b0(c);                   // game window (created on first use)
    HWND hwnd = (HWND)(uintptr_t)c->eax;
    HDC dc = GetDC(hwnd);
    M32(0x556130) = (uint32_t)(uintptr_t)CreateCompatibleDC(dc);
    ReleaseDC(hwnd, dc);
    uint32_t w = M32(0x555af0), h = M32(0x555af8);
    c->ecx = w; c->edx = h;
    PUSH(0); f_4391d0(c);                   // 16 bit DIB section, bits pointer in 0x55612c
    uint32_t bits = M32(0x55612c);
    M32(0x555b08) = bits;                   // drawing buffer
    memset((void*)(uintptr_t)bits, 0, w * h * 2);
    M32(0x555b04) = w;                      // screen size
    M32(0x555afc) = h;
}

// 0x439720 - setGfxMode (wrapped): DirectX modes open the window display.
void f_439720(Cpu* c)
{
    uint32_t mode = M32(0x555b0c);
    if (!g_borderlessFullscreen || mode < 4 || mode > 9) {
        f_439720_orig(c);
        return;
    }
    // buffer size of each DirectX mode, as setGfxMode sets it (0x43974c-0x439862);
    // 320x240, 320x480 and 640x480 drew a 200 or 400 line image in the middle
    static const struct { uint8_t level; uint32_t w, h; } sizes[6] = {
        { 0, 320, 200 }, { 1, 320, 400 }, { 2, 640, 400 }, { 0, 320, 200 }, { 1, 320, 400 }, { 2, 640, 400 },
    };
    M32(0x555af4) = M32(0x555b10) == 1 ? 8 : 16;   // bits per pixel
    M8(0x555b00) = sizes[mode - 4].level;
    M32(0x555af0) = sizes[mode - 4].w;
    M32(0x555af8) = sizes[mode - 4].h;
    rt_log("setGfxMode: mode %u, %ux%u buffer", mode, sizes[mode - 4].w, sizes[mode - 4].h);
    open_window_display(c);
    c->esp += 4;
}

// 0x438bc0 - draws one step of the loading screen before a level (message
// and progress bar, 0x553298) and shows it, when the loading screen is on
// (0x555aa0). On 1997 machines each step took a while; now the whole
// loading is over in a few milliseconds and the screen cannot be seen.
// Each step now stays on screen at least LOADING_STEP_MS since the previous
// one, adding at most LOADING_MAX_MS to a whole loading (REAP_LOADING_MS=n
// changes the step time, 0 turns it off); steps that already take longer are
// not delayed.
static const DWORD LOADING_STEP_MS = 60;
static const DWORD LOADING_MAX_MS = 1000;

void f_438bc0(Cpu* c)
{
    static DWORD s_stepMs = (DWORD)-1, s_last, s_added;
    if (s_stepMs == (DWORD)-1) {
        const char* e = getenv("REAP_LOADING_MS");
        s_stepMs = e ? (DWORD)atoi(e) : LOADING_STEP_MS;
    }
    bool shown = M8(0x555aa0) != 0;
    f_438bc0_orig(c);
    if (!shown || !s_stepMs) return;
    DWORD since = timeGetTime() - s_last;
    DWORD wait;
    if (since >= 1000) {            // first step of a loading
        s_added = 0;
        wait = s_stepMs;
    } else {
        wait = since < s_stepMs ? s_stepMs - since : 0;
    }
    if (s_added + wait > LOADING_MAX_MS) wait = LOADING_MAX_MS > s_added ? LOADING_MAX_MS - s_added : 0;
    s_added += wait;
    if (trace_enabled()) rt_log("loading screen step: progress %d, waiting %u ms", (int)M32(0x553298), wait);
    if (wait) Sleep(wait);
    s_last = timeGetTime();
}
