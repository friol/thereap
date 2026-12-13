#pragma once
#include "cpu.h"

typedef void (*GuestFn)(Cpu*);
struct FuncEntry { uint32_t addr; GuestFn fn; };
struct ImportEntry { uint32_t slot; const char* dll; const char* name; };
struct ImageSection { uint32_t va; const unsigned char* data; uint32_t size; };

// generated tables
extern const FuncEntry g_funcTable[];
extern const unsigned g_funcCount;
extern const uint32_t g_stubTable[];
extern const unsigned g_stubCount;
extern const ImportEntry g_importTable[];
extern const unsigned g_importCount;
extern const uint32_t g_entryPoint;
extern const ImageSection g_imageSections[];
extern const unsigned g_imageSectionCount;
extern const uint32_t g_imageBase, g_imageSize, g_textStart, g_textEnd;

// runtime services
Cpu* cpu_current();
GuestFn find_function(uint32_t addr);
void rt_log(const char* fmt, ...);
[[noreturn]] void rt_fatal(const char* fmt, ...);

// native replacements for imports: returns address or 0
void* override_import(const char* dll, const char* name);

bool trace_enabled();   // REAP_TRACE environment variable set

// fullscreen was chosen: the game runs in a borderless window covering the screen
extern bool g_borderlessFullscreen;

// game_files.cpp: startup checks of the game installation
void select_game_folder();
void check_game_files();
