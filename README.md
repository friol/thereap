# The Reap – recompiled port for modern Windows

![Screenshot 1](reap_20261213_114555_054.png)
![Screenshot 2](reap_20261213_114727_332.png)
![Screenshot 3](reap_20261213_114825_551.png)
![Screenshot 4](reap_20261213_114539_425.png)

A port of `thereap.exe` (The Reap, Housemarque 1997, version of 23 December 1997)
to a Visual Studio C++ project. A static recompiler (`tools/recomp.py`) translated
the original x86 code into C++, and a hand-written runtime runs it on
Windows 10/11.

The project contains only the files needed to rebuild the executable. The game's data, levels and DLLs
come from your own original copy.

## Requirements

- Visual Studio 2026 with the "Desktop development with C++" workload (toolset
  v145, includes MASM). The build is **Win32 (x86)** because the game uses 32-bit
  DLLs.
- To regenerate `gen\`: Python 3 with `py -m pip install pefile capstone`.
- An installed copy of the game, with:
  - `DATA\`, `levels\`, `scripts\`
  - `Reaper.dll`, `SPS.dll`, `HMGWin.dll`, `hmsdecod.dll`, `midas11.dll`
- The game CD (or a mounted image of it). As in the original, the game looks for a
  drive whose volume label is `THEREAP` and does not start without it.

## Building and playing

1. If `gen\` is missing (it is not under version control), generate it from your
   own `thereap.exe`:
   ```
   generate.bat C:\path\to\the\game\thereap.exe
   ```
2. Open `TheReap.sln`, select **Release | x86** and build.
3. Copy `bin\Release\TheReapPort.exe` into the game folder (next to the DLLs) and
   start it from there. The name differs from `thereap.exe` on purpose: Windows
   file names are not case-sensitive, so a `TheReap.exe` would overwrite the
   original.
4. In the "Select Video Mode" dialog:
   - **Window** opens a window enlarged to the largest integer multiple of
     320×200 that fits the screen. You can resize or maximize it.
   - **Fullscreen** and **Fullscreen TV** cover the whole screen, followed by a
     resolution under "Microsoft DirectX" (see below).

## Layout

| Path | Contents |
|---|---|
| `tools\recomp.py` | Recompiler: disassembles `thereap.exe` and generates the C++ |
| `tools\extract_res.py` | Extracts resources (dialogs, icon, bitmap) into `gen\thereap.rc` |
| `tools\replaced.txt` | Original functions replaced by hand-written code |
| `tools\wrapped.txt` | Original functions wrapped by hand-written code |
| `tools\make_manifest.py` | Generates the list of game files (`src\game_files.inc`) |
| `gen\` | Generated code (do not edit by hand: it is regenerated) |
| `src\cpu.h` | CPU state, memory access, emulated x87 FPU |
| `src\runtime.cpp` | Image loading, imports, native↔guest trampolines |
| `src\guest_area.asm` | Reserves the address space of the original executable |
| `src\overrides.cpp` | Native replacements of imported functions (CRT, window, audio) |
| `src\patches.cpp` | Hand-written replacements of game functions |
| `src\game_files.cpp` | Startup check of the game files |

## How it works

- **One C++ function per original function**: `f_42fa70(Cpu* c)` is the code at
  address `0x42fa70`. Each line carries the original x86 instruction as a comment.
  Registers live in `Cpu`. Flags are computed only where they are used, and a
  comparison followed by a jump becomes a plain C `if`.
- **Same addresses as the original**: the executable is linked at base `0x400000`
  and `guest_area.asm` reserves `0x401000–0x5B5000`, where the original sections
  are copied at startup. The game's pointers are therefore real pointers, and the
  original DLLs and Windows use them directly.
- **Calls to native code** (Windows, DirectX, the game's DLLs) run on the game's
  stack through an assembly trampoline, so every calling convention works without
  knowing the function signatures.
- **Calls from native code into the game** (window procedure, dialogs, threads,
  video decoder vtable): a small stub written at the original address of these
  functions enters the recompiled code.

## Changes from the original

- Startup check of the game files (`src\game_files.cpp`): if any file of a
  complete installation is missing (the `DATA`, `levels` and `scripts` folders and
  the game's DLLs), the port lists the missing files, writes them to the log and
  asks whether to start the game anyway. The default answer is no, which exits at
  once. The list is `src\game_files.inc`, generated with
  `py tools\make_manifest.py <game folder>`. It holds file names only, no content,
  and leaves out `DATA\XFACTOR.CFG`, which the game writes itself. If the port is
  started from another working folder that has no `DATA`, it switches to the
  folder of the executable.
- Window mode: the process is DPI-aware, the window is large and resizable, and
  the image is scaled to the client area (`src\overrides.cpp` and
  `apply_data_patches`).
- Frame limiter (`f_4228e0` in `src\patches.cpp`): the game logic runs at least
  one 10 ms step per frame, so on a modern PC (hundreds of fps) the game ran too
  fast. Each frame now lasts at least 11 ms (about 90 fps).
- Fullscreen: the game's DirectX modes need 8/16-bit display modes, which
  Windows 10/11 no longer offers. The dialog disabled them all, and fullscreen
  ran with no window. The DirectX resolutions can now be selected. They run in a
  borderless window that covers the screen and draw into a buffer of the mode's
  size: 320x200, 320x400 or 640x400 (320x240, 320x480 and 640x480 use an image of
  200 or 400 lines). The image is 4:3 between black bars, with no mouse pointer.
  "Fullscreen TV" (alternate lines) works with the 400-line modes, and
  "Fullscreen 8 bit" uses 16 bits. The Scitech Display Doctor modes (a DOS driver)
  stay disabled. Code: `f_445630`, `f_42f9d0` and `f_439720` in `src\patches.cpp`,
  plus `src\overrides.cpp`.
- Loading screen before each level ("seeking level position" and similar): on a
  modern PC it lasted a few milliseconds. Each step now stays visible for at least
  60 ms, adding at most 1 second to each loading (`f_438bc0` in
  `src\patches.cpp`). `REAP_LOADING_MS=n` changes the length of a step, and `0`
  turns the delay off.
- Audio: the game polls MIDAS (`MIDASpoll`) only about every 75 ms. With the
  emulated DirectSound of Windows 10/11 this can cause clicks, so a port thread
  also polls it every 10 ms (`src\overrides.cpp`). For comparisons:
  `REAP_AUDIO_POLL=0` (original behaviour), `REAP_DSOUND_MODE=0` (waveOut instead
  of DirectSound), `REAP_DSOUND_BUFLEN=ms` (DirectSound buffer length),
  `REAP_MIXRATE=44100` (mixing rate; the game uses 22050).

## Modifying the game

To rewrite a function as readable C++:
1. add its address to `tools\replaced.txt`;
2. regenerate `gen\` (`generate.bat`);
3. implement `void f_XXXXXX(Cpu* c)` in `src\patches.cpp`, following the original
   calling convention: arguments on the stack or in `ecx`/`edx`, result in
   `c->eax`, and `c->esp += 4` to remove the return address, plus the arguments
   if the function popped them.

To add code before or after an original function without rewriting it, list its
address in `tools\wrapped.txt`. The generated code becomes `f_XXXXXX_orig`, and
you write `f_XXXXXX` in `src\patches.cpp`, which calls it.

This way the game can be moved to readable C++ one piece at a time, and it stays
buildable and playable throughout.

## Diagnostics

- At startup the port writes `reap_port.log` in the game folder. On an error it
  records the address and the registers.
- With the environment variable `REAP_STATS=1`, the log records fps and ticks per
  second every 2 seconds. The correct game speed is 100 ticks/s.
- With `REAP_TRACE=1`, the log also records the debug messages left in the
  original game, the DirectDraw calls and, every 3 seconds, where each thread is.
- With `REAP_FS_RECT=x,y,width,height`, the "fullscreen" window covers only that
  rectangle, which lets you test fullscreen without covering the screen.
- `bin\<config>\TheReapPort.map` maps a crash address to its `f_XXXXXX`
  function.

## Notes

- The `gen\` folder is derived from the original executable (code, data and
  resources). `.gitignore` excludes it, and everyone regenerates it from their
  own copy.
- SEH/C++ exceptions raised by the original code are not supported. The game does
  not use them in normal operation.
