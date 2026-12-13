// Startup check of the game files. The port contains only the executable:
// the data (DATA, levels, scripts) and the game's DLLs come from an
// installation of the game. Without them the original code fails late and
// in odd ways (a missing sprite file stops the game in the middle of a
// level), so the port checks them all before starting; if any is missing it
// lists them and asks whether to start anyway. The list is
// src/game_files.inc (tools/make_manifest.py).
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "runtime.h"

static const char* const g_gameFiles[] = {
#include "game_files.inc"
};

// The game opens its files relative to the current directory. When started
// from elsewhere (a shortcut without a working folder), use the folder of
// the executable if the game is there.
void select_game_folder()
{
    if (GetFileAttributesA("DATA") != INVALID_FILE_ATTRIBUTES) return;
    char dir[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, dir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return;
    char* slash = strrchr(dir, '\\');
    if (!slash) return;
    *slash = 0;
    char data[MAX_PATH + 8];
    sprintf_s(data, "%s\\DATA", dir);
    if (GetFileAttributesA(data) != INVALID_FILE_ATTRIBUTES) SetCurrentDirectoryA(dir);
}

void check_game_files()
{
    const int count = (int)(sizeof g_gameFiles / sizeof g_gameFiles[0]);
    const int shown = 15;
    char list[2048] = "";
    int missing = 0;
    for (int i = 0; i < count; i++) {
        DWORD a = GetFileAttributesA(g_gameFiles[i]);
        if (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY)) continue;
        rt_log("missing game file: %s", g_gameFiles[i]);
        if (missing < shown) {
            strcat_s(list, "\n    ");
            strcat_s(list, g_gameFiles[i]);
        }
        missing++;
    }
    if (!missing) {
        rt_log("game files: all %d present", count);
        return;
    }
    if (missing > shown) {
        char more[64];
        sprintf_s(more, "\n    ... and %d more (see reap_port.log)", missing - shown);
        strcat_s(list, more);
    }
    char dir[MAX_PATH];
    GetCurrentDirectoryA(MAX_PATH, dir);
    char msg[3072];
    sprintf_s(msg,
              "%d of the %d game files are missing in\n%s\n%s\n\n"
              "This program contains only the game executable. Put it in the folder of an "
              "installed copy of The Reap, with the DATA, levels and scripts folders and the "
              "game's DLLs.\n\n"
              "Start the game anyway? It may stop or misbehave when it needs a missing file.",
              missing, count, dir, list);
    rt_log("game files: %d of %d missing", missing, count);
    // without a message box (REAP_NO_MSGBOX) nobody can answer: exit
    if (!getenv("REAP_NO_MSGBOX") &&
        MessageBoxA(NULL, msg, "The Reap - game files missing", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES) {
        rt_log("game files: starting anyway");
        return;
    }
    ExitProcess(1);
}
