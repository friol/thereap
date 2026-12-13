// CPU state and helpers used by the recompiled code.
// Guest addresses are host addresses: the original image is mapped at its
// original base (0x400000) inside this 32-bit process.
#pragma once
#include <stdint.h>
#include <math.h>

#define GPR(e, x, l, h) union { uint32_t e; uint16_t x; struct { uint8_t l, h; }; }

struct Cpu {
    GPR(eax, ax, al, ah);          // +0
    GPR(ecx, cx, cl, ch);          // +4
    GPR(edx, dx, dl, dh);          // +8
    GPR(ebx, bx, bl, bh);          // +12
    union { uint32_t esp; uint16_t sp; };   // +16
    union { uint32_t ebp; uint16_t bp; };   // +20
    union { uint32_t esi; uint16_t si; };   // +24
    union { uint32_t edi; uint16_t di; };   // +28
    // --- fields used by the native<->guest trampolines (offsets fixed) ---
    uint32_t host_esp;      // +32 host stack while running native code
    uint32_t bridge_host;   // +36 host stack for a bridge into guest code
    double   fret;          // +40 float return value crossing native boundary
    uint32_t fret_valid;    // +48
    uint32_t pad0;          // +52
    // --- the rest ---
    uint32_t fs0;           // virtualized fs:[0] (SEH chain head)
    double   fpr[8];        // x87 register stack (emulated as double)
    uint32_t ftop;
    uint16_t fsw, fcw;
};

#define M8(a)   (*(uint8_t*)(uintptr_t)(uint32_t)(a))
#define M16(a)  (*(uint16_t*)(uintptr_t)(uint32_t)(a))
#define M32(a)  (*(uint32_t*)(uintptr_t)(uint32_t)(a))
#define M64(a)  (*(uint64_t*)(uintptr_t)(uint32_t)(a))
#define MF32(a) (*(float*)(uintptr_t)(uint32_t)(a))
#define MF64(a) (*(double*)(uintptr_t)(uint32_t)(a))

#define PUSH(v) do { uint32_t t_ = (uint32_t)(v); c->esp -= 4; M32(c->esp) = t_; } while (0)
#define POP(d)  do { uint32_t t_ = M32(c->esp); c->esp += 4; (d) = t_; } while (0)

// ---------------------------------------------------------------- x87
#define ST(i) (c->fpr[(c->ftop + (i)) & 7])
static inline void fpush(Cpu* c, double v) { c->ftop = (c->ftop - 1) & 7; c->fpr[c->ftop] = v; }
static inline void fpop(Cpu* c) { c->ftop = (c->ftop + 1) & 7; }
static inline void fcom(Cpu* c, double a, double b)
{
    c->fsw &= ~0x4500;
    if (a < b) c->fsw |= 0x0100;
    else if (a == b) c->fsw |= 0x4000;
    else if (!(a > b)) c->fsw |= 0x4500;
}
static inline uint16_t fstsw(Cpu* c) { return (uint16_t)((c->fsw & ~0x3800) | ((c->ftop & 7) << 11)); }
static inline double frndint(Cpu* c, double v)
{
    switch ((c->fcw >> 10) & 3) {
    case 0: return nearbyint(v);
    case 1: return floor(v);
    case 2: return ceil(v);
    default: return trunc(v);
    }
}
static inline int32_t fist32(Cpu* c, double v) { return (int32_t)frndint(c, v); }
static inline int64_t fist64(Cpu* c, double v) { return (int64_t)frndint(c, v); }

// ---------------------------------------------------------------- string ops (DF = 0)
static inline void rep_movsd(Cpu* c) { while (c->ecx) { M32(c->edi) = M32(c->esi); c->esi += 4; c->edi += 4; c->ecx--; } }
static inline void rep_movsw(Cpu* c) { while (c->ecx) { M16(c->edi) = M16(c->esi); c->esi += 2; c->edi += 2; c->ecx--; } }
static inline void rep_movsb(Cpu* c) { while (c->ecx) { M8(c->edi) = M8(c->esi); c->esi++; c->edi++; c->ecx--; } }
static inline void rep_stosd(Cpu* c) { while (c->ecx) { M32(c->edi) = c->eax; c->edi += 4; c->ecx--; } }
static inline void rep_stosw(Cpu* c) { while (c->ecx) { M16(c->edi) = c->ax; c->edi += 2; c->ecx--; } }
static inline void rep_stosb(Cpu* c) { while (c->ecx) { M8(c->edi) = c->al; c->edi++; c->ecx--; } }
static inline void movsd(Cpu* c) { M32(c->edi) = M32(c->esi); c->esi += 4; c->edi += 4; }
static inline void movsw(Cpu* c) { M16(c->edi) = M16(c->esi); c->esi += 2; c->edi += 2; }
static inline void movsb(Cpu* c) { M8(c->edi) = M8(c->esi); c->esi++; c->edi++; }
static inline void stosd(Cpu* c) { M32(c->edi) = c->eax; c->edi += 4; }
static inline void stosw(Cpu* c) { M16(c->edi) = c->ax; c->edi += 2; }
static inline void stosb(Cpu* c) { M8(c->edi) = c->al; c->edi++; }

// ---------------------------------------------------------------- control transfer
// All of these expect the return address already pushed on the guest stack.
void call_native(Cpu* c, uint32_t target);     // native code or guest function
void call_indirect(Cpu* c, uint32_t target);
void jump_indirect(Cpu* c, uint32_t target);
void bad_call(Cpu* c, uint32_t target);
void bad_jump(Cpu* c, uint32_t target);
void bad_switch(Cpu* c, uint32_t at);
void unsupported(Cpu* c, uint32_t at);
void fallthrough(Cpu* c, uint32_t at);
