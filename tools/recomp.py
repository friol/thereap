"""Static recompiler: translates thereap.exe (x86, MSVC 5) into C++ source.

Usage: py recomp.py <path/to/thereap.exe> <output dir>

Generates:
  funcs.h          declarations of all recompiled functions
  code_NN.cpp      recompiled functions
  functable.cpp    address -> function table, stub list, import table
  image_data.cpp   initialized contents of the original data sections
"""
import sys, os, struct, collections
import pefile
from capstone import *
from capstone.x86 import *

EXE, OUT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)

pe = pefile.PE(EXE)
# Only the original executable (23/12/1997 build) is supported.
if pe.FILE_HEADER.TimeDateStamp != 0x349F9A83 or pe.OPTIONAL_HEADER.SizeOfImage != 0x1B5000:
    sys.exit('%s is not the original thereap.exe (23/12/1997). Is it the port itself?' % EXE)
BASE = pe.OPTIONAL_HEADER.ImageBase
img = bytearray(pe.get_memory_mapped_image())
text = [s for s in pe.sections if s.Name.startswith(b'.text')][0]
TS, TE = BASE + text.VirtualAddress, BASE + text.VirtualAddress + text.Misc_VirtualSize
ENTRY = BASE + pe.OPTIONAL_HEADER.AddressOfEntryPoint

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def rd32(va): return struct.unpack_from('<I', img, va - BASE)[0]

imports = {}   # iat slot va -> (dll, name)
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for i in e.imports:
        imports[i.address] = (e.dll.decode(), i.name.decode() if i.name else '#%d' % i.ordinal)

cache = {}
def dis(va):
    if va not in cache:
        try: cache[va] = next(md.disasm(bytes(img[va - BASE: va - BASE + 16]), va))
        except StopIteration: cache[va] = None
    return cache[va]

WEIRD = set('in out hlt daa les lds bound int1 salc lcall ljmp enter insb outsb cli sti cldemote aad aam das aaa aas into iretd int arpl retf'.split())

# ---------------------------------------------------------------- discovery
jt_starts = set()
for va in range(TS, TE - 7):
    o = va - BASE
    if img[o] == 0xFF and ((img[o+1] >> 3) & 7) == 4 and (img[o+1] & 0xC7) == 0x04 and (img[o+2] & 7) == 5 and (img[o+2] >> 6) == 2:
        jt_starts.add(rd32(va + 3))

def jump_table(ins):
    op = ins.operands[0]
    t0 = op.mem.disp & 0xffffffff
    t, tgt = t0, []
    while TS <= t < TE:
        v = rd32(t)
        if not (TS <= v < TE): break
        if t != t0 and t in jt_starts: break
        tgt.append(v); t += 4
    return tgt

def is_jtab(ins):
    op = ins.operands[0]
    return op.type == X86_OP_MEM and op.mem.scale == 4 and op.mem.base == 0 and op.mem.index != 0 and TS <= (op.mem.disp & 0xffffffff) < TE

text_data_refs = set()   # addresses inside .text read as data (tables)

def trace(entry, stop_at=None):
    """Collect instruction addresses of the body starting at entry.
    stop_at: set of other function entries: jumps there become tail calls."""
    seen = set(); work = [entry]; calls = set(); imms = set(); ok = True
    while work:
        va = work.pop()
        while True:
            if va in seen: break
            if stop_at is not None and va != entry and va in stop_at: break
            if not (TS <= va < TE): ok = False; break
            ins = dis(va)
            if ins is None: ok = False; break
            m = ins.mnemonic
            if m in WEIRD: ok = False; break
            seen.add(va)
            for op in ins.operands:
                if op.type == X86_OP_IMM and TS <= (op.imm & 0xffffffff) < TE and m != 'call' and not m.startswith('j') and not m.startswith('loop'):
                    imms.add(op.imm & 0xffffffff)
                if op.type == X86_OP_MEM and TS <= (op.mem.disp & 0xffffffff) < TE and not (m == 'jmp' and is_jtab(ins)):
                    text_data_refs.add(op.mem.disp & 0xffffffff)
            if m == 'call':
                op = ins.operands[0]
                if op.type == X86_OP_IMM: calls.add(op.imm)
            elif m.startswith('j') or m.startswith('loop'):
                op = ins.operands[0]
                if op.type == X86_OP_IMM:
                    t = op.imm
                    if not (stop_at is not None and t != entry and t in stop_at):
                        work.append(t)
                elif m == 'jmp' and is_jtab(ins):
                    for t in jump_table(ins):
                        if not (stop_at is not None and t != entry and t in stop_at):
                            work.append(t)
                if m == 'jmp': break
            if m in ('ret', 'int3'): break
            va += ins.size
    return seen, calls, imms, ok

data_ptrs = []
for s in pe.sections:
    if s.Name.startswith(b'.text'): continue
    a = BASE + s.VirtualAddress
    for off in range(0, min(s.Misc_VirtualSize, s.SizeOfRawData) - 3):
        v = rd32(a + off)
        if TS <= v < TE: data_ptrs.append((a + off, v))

why = {}
taken = set()
cand = collections.deque([(ENTRY, 'entry')] + [(v, 'data') for a, v in data_ptrs])
rejected = set()
while cand:
    va, w = cand.popleft()
    if va in why:
        if w in ('call', 'entry') and why[va] not in ('call', 'entry'): why[va] = w
        if w in ('imm', 'data'): taken.add(va)
        continue
    if va in rejected or va in jt_starts: continue
    seen, calls, imms, ok = trace(va)
    if not ok:
        rejected.add(va); continue
    why[va] = w
    if w in ('imm', 'data'): taken.add(va)
    for c in calls: cand.append((c, 'call'))
    for i in imms: cand.append((i, 'imm'))

# "strong" entries: real function starts. Jumps to them become tail calls.
strong = set(v for v, w in why.items() if w in ('call', 'entry'))
funcs = sorted(why)
print('functions: %d (strong %d)' % (len(funcs), len(strong)))

# ---------------------------------------------------------------- helpers
REGS32 = ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi']
def rn(r): return md.reg_name(r)
UT = {1: 'uint8_t', 2: 'uint16_t', 4: 'uint32_t', 8: 'uint64_t'}
ST = {1: 'int8_t', 2: 'int16_t', 4: 'int32_t', 8: 'int64_t'}
MASK = {1: 0xff, 2: 0xffff, 4: 0xffffffff}
SMIN = {1: '0x80', 2: '0x8000', 4: '0x80000000u'}
SMAX = {1: '0x7f', 2: '0x7fff', 4: '0x7fffffffu'}
BITS = {1: 8, 2: 16, 4: 32}
MACC = {1: 'M8', 2: 'M16', 4: 'M32', 8: 'M64'}

class Unsupported(Exception): pass

def hx(v):
    v &= 0xffffffff
    return '0x%x' % v if v > 9 else str(v)

def maddr(op):
    m = op.mem
    parts = []
    if m.base: parts.append('c->' + rn(m.base))
    if m.index:
        parts.append('c->%s' % rn(m.index) + ('*%d' % m.scale if m.scale != 1 else ''))
    d = m.disp
    if parts:
        if d > 0: parts.append(hx(d))
        elif d < 0:
            if -d < 0x10000000: return '(' + ' + '.join(parts) + ' - ' + hx(-d) + ')'
            parts.append(hx(d))
        return '(' + ' + '.join(parts) + ')' if len(parts) > 1 else parts[0]
    return hx(d) + 'u' if (d & 0xffffffff) > 9 else hx(d)

def mref(op, size=None):
    size = size or op.size
    if op.mem.segment == X86_REG_FS:
        if op.mem.base == 0 and op.mem.index == 0 and op.mem.disp == 0 and size == 4:
            return 'c->fs0'
        raise Unsupported('fs access')
    if op.mem.segment not in (0, X86_REG_DS, X86_REG_SS, X86_REG_ES):
        raise Unsupported('segment')
    return '%s(%s)' % (MACC[size], maddr(op))

def opexpr(op, size=None):
    """rvalue/lvalue expression for an operand."""
    if op.type == X86_OP_REG:
        if rn(op.reg) in ('es', 'cs', 'ss', 'ds', 'fs', 'gs') or not rn(op.reg)[0] in 'abcdes':
            raise Unsupported('register ' + rn(op.reg))
        return 'c->' + rn(op.reg)
    if op.type == X86_OP_MEM: return mref(op, size)
    if op.type == X86_OP_IMM:
        s = size or op.size
        return hx(op.imm & MASK[s]) + ('u' if s == 4 and (op.imm & MASK[s]) > 9 else '')
    raise Unsupported('operand')

# ---------------------------------------------------------------- flags model
# Flags: C, Z, S, O. Each producer has a "kind" and defines a set of flags.
ALLF = frozenset('CZSO')
COND = {  # jcc suffix -> needed flags, composition
    'o': ('O', '{O}'), 'no': ('O', '!{O}'),
    'b': ('C', '{C}'), 'ae': ('C', '!{C}'),
    'e': ('Z', '{Z}'), 'ne': ('Z', '!{Z}'),
    'be': ('CZ', '({C} || {Z})'), 'a': ('CZ', '(!{C} && !{Z})'),
    's': ('S', '{S}'), 'ns': ('S', '!{S}'),
    'l': ('SO', '({S} != {O})'), 'ge': ('SO', '({S} == {O})'),
    'le': ('ZSO', '({Z} || {S} != {O})'), 'g': ('ZSO', '(!{Z} && {S} == {O})'),
}
CALIAS = {'z': 'e', 'nz': 'ne', 'c': 'b', 'nc': 'ae', 'nae': 'b', 'nb': 'ae', 'na': 'be', 'nbe': 'a',
          'nge': 'l', 'nl': 'ge', 'ng': 'le', 'nle': 'g'}

def cond_of(m, prefix):
    s = m[len(prefix):]
    return CALIAS.get(s, s)

def producer_info(ins):
    """-> (kind, size, defined flags) or None if flags untouched.
    kind in SUB, ADD, LOGIC, INC, DEC, EXPL, UNDEF"""
    m = ins.mnemonic
    ops = ins.operands
    sz = ops[0].size if ops else 4
    if m in ('cmp', 'sub'): return ('SUB', sz, ALLF)
    if m == 'neg': return ('SUB', sz, ALLF)
    if m in ('scasb', 'repne scasb', 'repe scasb'): return ('SUB', 1, ALLF)
    if m == 'add': return ('ADD', sz, ALLF)
    if m in ('and', 'or', 'xor', 'test'): return ('LOGIC', sz, ALLF)
    if m == 'inc': return ('INC', sz, frozenset('ZSO'))
    if m == 'dec': return ('DEC', sz, frozenset('ZSO'))
    if m in ('adc', 'sbb', 'shl', 'shr', 'sar', 'sal', 'imul', 'mul'): return ('EXPL', sz, ALLF)
    if m in ('rol', 'ror'): return ('EXPL', sz, frozenset('CO'))
    if m == 'sahf': return ('EXPL', 1, frozenset('CZS'))
    if m in ('stc', 'clc', 'cmc'): return ('EXPL', 4, frozenset('C'))
    if m in ('div', 'idiv'): return ('UNDEF', 4, ALLF)
    return None

def consumer_flags(ins):
    m = ins.mnemonic
    if m.startswith('j') and m not in ('jmp', 'jecxz', 'jcxz'):
        return set(COND[cond_of(m, 'j')][0])
    if m.startswith('set'): return set(COND[cond_of(m, 'set')][0])
    if m in ('adc', 'sbb', 'cmc'): return {'C'}
    if m in ('loopne', 'loope'): return {'Z'}
    return set()

# static flag expressions per kind (vars: SUB fa fb, ADD ga gb, LOGIC lr, INC/DEC ir)
def kind_flag(kind, sz, f):
    T, S = UT[sz], ST[sz]
    if kind == 'SUB':
        return {'Z': '((%s)fa == (%s)fb)' % (T, T), 'C': '((%s)fa < (%s)fb)' % (T, T),
                'S': '((%s)(fa - fb) < 0)' % S, 'O': '((%s)((fa ^ fb) & (fa ^ (fa - fb))) < 0)' % S}[f]
    if kind == 'ADD':
        return {'Z': '((%s)(ga + gb) == 0)' % T, 'C': '((%s)(ga + gb) < (%s)ga)' % (T, T),
                'S': '((%s)(ga + gb) < 0)' % S, 'O': '((%s)(~(ga ^ gb) & (ga ^ (ga + gb))) < 0)' % S}[f]
    if kind == 'LOGIC':
        return {'Z': '((%s)lr == 0)' % T, 'S': '((%s)lr < 0)' % S, 'C': '0', 'O': '0'}[f]
    if kind in ('INC', 'DEC'):
        if f == 'O': return '((%s)ir == %s)' % (T, SMIN[sz] if kind == 'INC' else SMAX[sz])
        return {'Z': '((%s)ir == 0)' % T, 'S': '((%s)ir < 0)' % S}[f]
    raise KeyError(kind)

def sub_direct(cc, sz):
    T, S = UT[sz], ST[sz]
    a, b = 'fa', 'fb'
    d = {'e': '(%s)fa == (%s)fb' % (T, T), 'ne': '(%s)fa != (%s)fb' % (T, T),
         'b': '(%s)fa < (%s)fb' % (T, T), 'ae': '(%s)fa >= (%s)fb' % (T, T),
         'be': '(%s)fa <= (%s)fb' % (T, T), 'a': '(%s)fa > (%s)fb' % (T, T),
         'l': '(%s)fa < (%s)fb' % (S, S), 'ge': '(%s)fa >= (%s)fb' % (S, S),
         'le': '(%s)fa <= (%s)fb' % (S, S), 'g': '(%s)fa > (%s)fb' % (S, S),
         's': '(%s)(fa - fb) < 0' % S, 'ns': '(%s)(fa - fb) >= 0' % S}
    return d.get(cc)

def logic_direct(cc, sz):
    T, S = UT[sz], ST[sz]
    d = {'e': '(%s)lr == 0' % T, 'ne': '(%s)lr != 0' % T, 's': '(%s)lr < 0' % S, 'ns': '(%s)lr >= 0' % S,
         'l': '(%s)lr < 0' % S, 'ge': '(%s)lr >= 0' % S, 'le': '(%s)lr <= 0' % S, 'g': '(%s)lr > 0' % S,
         'b': '0', 'ae': '1', 'be': '(%s)lr == 0' % T, 'a': '(%s)lr != 0' % T, 'o': '0', 'no': '1'}
    return d.get(cc)

EXPLVAR = {'C': 'fcf', 'Z': 'fzf', 'S': 'fsf', 'O': 'fof'}

# ---------------------------------------------------------------- function compile
class Func:
    def __init__(self, entry):
        self.entry = entry
        others = strong - {entry}
        body, _, _, ok = trace(entry, stop_at=others)
        self.ok = ok
        self.addrs = sorted(body)
        self.ins = {a: dis(a) for a in self.addrs}

    def succs(self, a):
        ins = self.ins[a]; m = ins.mnemonic
        nxt = a + ins.size
        if m in ('ret', 'int3'): return []
        if m.startswith('j') or m.startswith('loop'):
            op = ins.operands[0]
            out = []
            if op.type == X86_OP_IMM:
                if op.imm in self.ins: out.append(op.imm)
            elif m == 'jmp' and is_jtab(ins):
                out += [t for t in jump_table(ins) if t in self.ins]
            if m != 'jmp' and nxt in self.ins: out.append(nxt)
            return out
        return [nxt] if nxt in self.ins else []

    def analyze_flags(self):
        preds = collections.defaultdict(list)
        for a in self.addrs:
            for s in self.succs(a): preds[s].append(a)
        self.pinfo = {a: producer_info(self.ins[a]) for a in self.addrs}
        UNK = frozenset([0])
        IN = {}; OUT = {}
        empty = {f: frozenset() for f in 'CZSO'}
        def transfer(a, inn):
            ins = self.ins[a]
            if ins.mnemonic == 'call':
                return {f: UNK for f in 'CZSO'}
            p = self.pinfo[a]
            if p is None: return inn
            out = dict(inn)
            for f in p[2]: out[f] = frozenset([a])
            return out
        work = collections.deque(self.addrs)
        inwork = set(self.addrs)
        while work:
            a = work.popleft(); inwork.discard(a)
            if a == self.entry or not preds[a]:
                inn = {f: UNK for f in 'CZSO'}
            else:
                inn = {f: frozenset() for f in 'CZSO'}
            for p in preds[a]:
                o = OUT.get(p)
                if o is None: continue
                for f in 'CZSO': inn[f] = inn[f] | o[f]
            IN[a] = inn
            o = transfer(a, inn)
            if OUT.get(a) != o:
                OUT[a] = o
                for s in self.succs(a):
                    if s not in inwork: work.append(s); inwork.add(s)
        self.IN = IN
        # decide per consumer
        self.need_vars = set()            # producers that must store kind vars
        self.force = collections.defaultdict(set)   # producer -> explicit flags
        self.cplan = {}                    # consumer -> {flag: ('kind', kind, sz) | ('expl',) | ('unk',)}
        self.warn = []
        for a in self.addrs:
            need = consumer_flags(self.ins[a])
            if not need: continue
            plan = {}
            for f in need:
                R = IN[a][f]
                if 0 in R or not R:
                    plan[f] = ('unk',); self.warn.append(a); continue
                keys = set((self.pinfo[p][0], self.pinfo[p][1]) for p in R)
                if len(keys) == 1 and list(keys)[0][0] not in ('EXPL', 'UNDEF'):
                    k = list(keys)[0]
                    plan[f] = ('kind', k[0], k[1], R)
                    self.need_vars |= R
                else:
                    plan[f] = ('expl',)
                    for p in R: self.force[p].add(f)
            self.cplan[a] = plan

    def flag_expr(self, a, f):
        p = self.cplan[a][f]
        if p[0] == 'kind': return kind_flag(p[1], p[2], f)
        if p[0] == 'expl': return EXPLVAR[f]
        return '0 /*UNKNOWN FLAG*/'

    def cond_expr(self, a, cc):
        need, tmpl = COND[cc]
        plan = self.cplan[a]
        kinds = set()
        for f in need:
            p = plan[f]
            kinds.add((p[0],) + ((p[1], p[2], p[3]) if p[0] == 'kind' else ()))
        if len(kinds) == 1:
            k = list(kinds)[0]
            if k[0] == 'kind' and k[1] == 'SUB':
                d = sub_direct(cc, k[2])
                if d: return d
            if k[0] == 'kind' and k[1] == 'LOGIC':
                d = logic_direct(cc, k[2])
                if d: return d
        return tmpl.format(**{f: self.flag_expr(a, f) for f in 'CZSO' if f in need} | {f: '' for f in 'CZSO' if f not in need})

    # emit flag stores for a producer given local a, b, r expressions
    def flag_stores(self, addr, kind, sz, a='a', b='b', r='r', extra=None):
        out = []
        if addr in self.need_vars:
            if kind == 'SUB': out.append('fa = %s; fb = %s;' % (a, b))
            elif kind == 'ADD': out.append('ga = %s; gb = %s;' % (a, b))
            elif kind == 'LOGIC': out.append('lr = %s;' % r)
            elif kind in ('INC', 'DEC'): out.append('ir = %s;' % r)
        fs = self.force.get(addr, set())
        if kind == 'EXPL':
            fs = set(self.pinfo[addr][2]) & self.live_expl(addr)
        if fs:
            T, S = UT[sz], ST[sz]
            ex = {}
            ex['Z'] = '(%s)%s == 0' % (T, r)
            ex['S'] = '(%s)%s < 0' % (S, r)
            if kind == 'SUB':
                ex['C'] = '%s < %s' % (a, b); ex['O'] = '((%s)((%s ^ %s) & (%s ^ %s)) < 0)' % (S, a, b, a, r)
            elif kind == 'ADD':
                ex['C'] = '(%s)%s < %s' % (T, r, a); ex['O'] = '((%s)(~(%s ^ %s) & (%s ^ %s)) < 0)' % (S, a, b, a, r)
            elif kind == 'LOGIC':
                ex['C'] = '0'; ex['O'] = '0'
            elif kind == 'INC':
                ex['O'] = '(%s)%s == %s' % (T, r, SMIN[sz])
            elif kind == 'DEC':
                ex['O'] = '(%s)%s == %s' % (T, r, SMAX[sz])
            if extra: ex.update(extra)
            for f in 'CZSO':
                if f in fs:
                    if f not in ex: raise Unsupported('flag %s for %s' % (f, kind))
                    out.append('%s = %s;' % (EXPLVAR[f], ex[f]))
        return ' '.join(out)

    def live_expl(self, addr):
        # explicit flags of an EXPL producer that some consumer reads
        return self.force.get(addr, set())

# ---------------------------------------------------------------- x87
def x87(fn, ins):
    b = bytes(ins.bytes)
    i = 0
    while b[i] in (0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf2, 0xf3): i += 1
    opc = b[i]; modrm = b[i + 1]
    mod, reg, rm = modrm >> 6, (modrm >> 3) & 7, modrm & 7
    memop = [o for o in ins.operands if o.type == X86_OP_MEM]
    if mod != 3:
        addr = maddr(memop[0])
        if memop[0].mem.segment not in (0, X86_REG_DS, X86_REG_SS): raise Unsupported('fpu seg')
    ARITH = ['add', 'mul', 'com', 'comp', 'sub', 'subr', 'div', 'divr']
    def arith(op, dst, src):
        if op == 'add': return '%s = %s + %s;' % (dst, dst, src)
        if op == 'mul': return '%s = %s * %s;' % (dst, dst, src)
        if op == 'sub': return '%s = %s - %s;' % (dst, dst, src)
        if op == 'subr': return '%s = %s - %s;' % (dst, src, dst)
        if op == 'div': return '%s = %s / %s;' % (dst, dst, src)
        if op == 'divr': return '%s = %s / %s;' % (dst, src, dst)
    if opc in (0xD8, 0xDC, 0xDA, 0xDE) and mod != 3:
        src = {0xD8: 'MF32(%s)', 0xDC: 'MF64(%s)', 0xDA: '(double)(int32_t)M32(%s)', 0xDE: '(double)(int16_t)M16(%s)'}[opc] % addr
        op = ARITH[reg]
        if op == 'com': return 'fcom(c, ST(0), %s);' % src
        if op == 'comp': return 'fcom(c, ST(0), %s); fpop(c);' % src
        return arith(op, 'ST(0)', src)
    if opc == 0xD8:  # st0 = st0 op st(i)
        op = ARITH[reg]
        if op == 'com': return 'fcom(c, ST(0), ST(%d));' % rm
        if op == 'comp': return 'fcom(c, ST(0), ST(%d)); fpop(c);' % rm
        return arith(op, 'ST(0)', 'ST(%d)' % rm)
    if opc in (0xDC, 0xDE) and mod == 3:
        if opc == 0xDE and modrm == 0xD9: return 'fcom(c, ST(0), ST(1)); fpop(c); fpop(c);'
        # st(i) = st(i) op st0 ; DC/DE E0 = subr, E8 = sub, F0 = divr, F8 = div
        op = {0: 'add', 1: 'mul', 4: 'subr', 5: 'sub', 6: 'divr', 7: 'div'}.get(reg)
        if op is None:
            if opc == 0xDC and reg in (2, 3):
                return 'fcom(c, ST(0), ST(%d));%s' % (rm, ' fpop(c);' if reg == 3 else '')
            raise Unsupported('x87 %02x %02x' % (opc, modrm))
        s = arith(op, 'ST(%d)' % rm, 'ST(0)')
        return s + (' fpop(c);' if opc == 0xDE else '')
    if opc == 0xD9:
        if mod != 3:
            if reg == 0: return 'fpush(c, MF32(%s));' % addr
            if reg == 2: return 'MF32(%s) = (float)ST(0);' % addr
            if reg == 3: return 'MF32(%s) = (float)ST(0); fpop(c);' % addr
            if reg == 5: return 'c->fcw = M16(%s);' % addr
            if reg == 7: return 'M16(%s) = c->fcw;' % addr
            raise Unsupported('x87 d9 mem')
        if reg == 0: return '{ double t = ST(%d); fpush(c, t); }' % rm
        if reg == 1: return '{ double t = ST(0); ST(0) = ST(%d); ST(%d) = t; }' % (rm, rm)
        simple = {0xE0: 'ST(0) = -ST(0);', 0xE1: 'ST(0) = fabs(ST(0));', 0xE8: 'fpush(c, 1.0);', 0xEE: 'fpush(c, 0.0);',
                  0xEB: 'fpush(c, 3.14159265358979323846);', 0xFA: 'ST(0) = sqrt(ST(0));', 0xFE: 'ST(0) = sin(ST(0));',
                  0xFF: 'ST(0) = cos(ST(0));', 0xF3: 'ST(1) = atan2(ST(1), ST(0)); fpop(c);', 0xFC: 'ST(0) = frndint(c, ST(0));',
                  0xE4: 'fcom(c, ST(0), 0.0);', 0xD0: ';', 0xF1: 'ST(1) = ST(1) * log2(ST(0)); fpop(c);',
                  0xFD: 'ST(0) = ldexp(ST(0), (int)ST(1));', 0xF8: 'ST(0) = fmod(ST(0), ST(1));',
                  0xF2: 'ST(0) = tan(ST(0)); fpush(c, 1.0);', 0xED: 'fpush(c, 0.69314718055994530942);',
                  0xEA: 'fpush(c, 1.44269504088896340736);', 0xEC: 'fpush(c, 0.30102999566398119521);',
                  0xF0: 'ST(0) = exp2(ST(0)) - 1.0;'}
        if modrm in simple: return simple[modrm]
        raise Unsupported('x87 d9 %02x' % modrm)
    if opc == 0xDB:
        if mod != 3:
            if reg == 0: return 'fpush(c, (double)(int32_t)M32(%s));' % addr
            if reg == 2: return 'M32(%s) = (uint32_t)fist32(c, ST(0));' % addr
            if reg == 3: return 'M32(%s) = (uint32_t)fist32(c, ST(0)); fpop(c);' % addr
            raise Unsupported('x87 db mem %d' % reg)
        if modrm == 0xE2: return ';'
        if modrm == 0xE3: return 'c->ftop = 0;'
        raise Unsupported('x87 db %02x' % modrm)
    if opc == 0xDD:
        if mod != 3:
            if reg == 0: return 'fpush(c, MF64(%s));' % addr
            if reg == 2: return 'MF64(%s) = ST(0);' % addr
            if reg == 3: return 'MF64(%s) = ST(0); fpop(c);' % addr
            if reg == 7: return 'M16(%s) = fstsw(c);' % addr
            raise Unsupported('x87 dd mem %d' % reg)
        if reg == 2: return 'ST(%d) = ST(0);' % rm
        if reg == 3: return 'ST(%d) = ST(0); fpop(c);' % rm
        if reg == 4: return 'fcom(c, ST(0), ST(%d));' % rm
        if reg == 5: return 'fcom(c, ST(0), ST(%d)); fpop(c);' % rm
        if reg == 0: return ';'
        raise Unsupported('x87 dd %02x' % modrm)
    if opc == 0xDA and modrm == 0xE9: return 'fcom(c, ST(0), ST(1)); fpop(c); fpop(c);'
    if opc == 0xDF:
        if mod != 3:
            if reg == 0: return 'fpush(c, (double)(int16_t)M16(%s));' % addr
            if reg == 2: return 'M16(%s) = (uint16_t)fist32(c, ST(0));' % addr
            if reg == 3: return 'M16(%s) = (uint16_t)fist32(c, ST(0)); fpop(c);' % addr
            if reg == 5: return 'fpush(c, (double)(int64_t)M64(%s));' % addr
            if reg == 7: return 'M64(%s) = (uint64_t)fist64(c, ST(0)); fpop(c);' % addr
            raise Unsupported('x87 df mem')
        if modrm == 0xE0: return 'c->ax = fstsw(c);'
        raise Unsupported('x87 df %02x' % modrm)
    raise Unsupported('x87 %02x %02x' % (opc, modrm))

# ---------------------------------------------------------------- emit
def cname(va): return 'f_%06x' % va

calls_out = collections.Counter()
unsupported = collections.Counter()
fs_warn = []

def emit_call_target(t, nxt):
    """code for a direct call to address t"""
    if t in why:
        return 'PUSH(%s); %s(c);' % (hx(nxt), cname(t))
    return 'PUSH(%s); bad_call(c, %s);' % (hx(nxt), hx(t))

def emit_func(fn):
    L = []
    fn.analyze_flags()
    targets = set()
    for a in fn.addrs:
        ins = fn.ins[a]; m = ins.mnemonic
        if m.startswith('j') or m.startswith('loop'):
            op = ins.operands[0]
            if op.type == X86_OP_IMM and op.imm in fn.ins: targets.add(op.imm)
            elif m == 'jmp' and is_jtab(ins): targets |= set(t for t in jump_table(ins) if t in fn.ins)
    if fn.entry in targets: pass
    body = []
    used = set()
    order = fn.addrs
    # the entry must come first
    if order[0] != fn.entry:
        body.append('goto L_%06x;' % fn.entry)
        targets.add(fn.entry)
    for idx, a in enumerate(order):
        ins = fn.ins[a]
        if a in targets: body.append('L_%06x:' % a)
        try:
            code = emit_ins(fn, ins)
        except Unsupported as e:
            unsupported[str(e)] += 1
            code = 'unsupported(c, 0x%x); /* %s */' % (a, e)
        body.append('    %-60s // %x: %s %s' % (code, a, ins.mnemonic, ins.op_str) if '\n' not in code else
                    '    // %x: %s %s\n%s' % (a, ins.mnemonic, ins.op_str, '\n'.join('    ' + l for l in code.split('\n'))))
        # fallthrough handling
        m = ins.mnemonic
        ends = m in ('ret', 'int3') or m == 'jmp'
        nxt = a + ins.size
        if not ends:
            if idx + 1 < len(order) and order[idx + 1] == nxt: continue
            if nxt in fn.ins:
                body.append('    goto L_%06x;' % nxt); targets.add(nxt)
            elif nxt in strong:
                body.append('    %s(c); return;  // fallthrough into next function' % cname(nxt))
            else:
                body.append('    fallthrough(c, 0x%x); return;' % nxt)
    # labels added late (fallthrough gotos) must exist
    text_body = '\n'.join(body)
    for t in targets:
        if 'L_%06x:' % t not in text_body:
            raise RuntimeError('missing label %x in %x' % (t, fn.entry))
    decl = []
    txt = text_body
    if 'fa' in txt: decl.append('uint32_t fa = 0, fb = 0;')
    if 'ga' in txt: decl.append('uint32_t ga = 0, gb = 0;')
    if 'lr' in txt: decl.append('uint32_t lr = 0;')
    if 'ir' in txt: decl.append('uint32_t ir = 0;')
    if 'fcf' in txt or 'fzf' in txt or 'fsf' in txt or 'fof' in txt: decl.append('bool fcf = 0, fzf = 0, fsf = 0, fof = 0;')
    # remove unused labels
    lines = text_body.split('\n')
    gotos = set()
    for l in lines:
        for part in l.split('goto L_')[1:]: gotos.add(part[:6])
    lines = [l for l in lines if not (l.startswith('L_') and l[2:8] not in gotos)]
    out = ['void %s(Cpu* c)\n{' % cname(fn.entry)]
    if decl: out.append('    ' + ' '.join(decl))
    out += lines
    out.append('}\n')
    return '\n'.join(out)

def setcc_expr(fn, a, cc): return fn.cond_expr(a, cc)

def emit_ins(fn, ins):
    a = ins.address; m = ins.mnemonic; ops = ins.operands
    nxt = a + ins.size
    if ins.bytes[0] in (0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF) or (ins.bytes[0] in (0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66) and len(ins.bytes) > 1 and ins.bytes[1] in range(0xD8, 0xE0)):
        return x87(fn, ins)
    if m == 'wait': return ';'
    if m == 'nop': return ';'
    if m == 'mov':
        d, s = ops
        return '%s = %s;' % (opexpr(d), opexpr(s, d.size))
    if m in ('movsx', 'movzx'):
        d, s = ops
        if m == 'movsx': return '%s = (%s)(%s)%s;' % (opexpr(d), UT[d.size], ST[s.size], opexpr(s))
        return '%s = %s;' % (opexpr(d), opexpr(s))
    if m == 'lea':
        return '%s = %s;' % (opexpr(ops[0]), maddr(ops[1]))
    if m == 'xchg':
        d, s = ops
        return '{ %s t = %s; %s = %s; %s = t; }' % (UT[d.size], opexpr(d), opexpr(d), opexpr(s), opexpr(s))
    if m == 'push':
        s = ops[0]
        if s.size == 2: raise Unsupported('push16')
        v = opexpr(s, 4)
        return 'PUSH(%s);' % v
    if m == 'pop':
        d = ops[0]
        return 'POP(%s);' % opexpr(d)
    if m == 'pushal':
        return '{ uint32_t t = c->esp; PUSH(c->eax); PUSH(c->ecx); PUSH(c->edx); PUSH(c->ebx); PUSH(t); PUSH(c->ebp); PUSH(c->esi); PUSH(c->edi); }'
    if m == 'popal':
        return 'POP(c->edi); POP(c->esi); POP(c->ebp); c->esp += 4; POP(c->ebx); POP(c->edx); POP(c->ecx); POP(c->eax);'
    if m in ('add', 'sub', 'and', 'or', 'xor', 'cmp', 'test', 'adc', 'sbb'):
        d, s = ops
        sz = d.size; T = UT[sz]
        de, se = opexpr(d), opexpr(s, sz)
        p = fn.pinfo[a]
        if m in ('xor', 'sub') and d.type == X86_OP_REG and s.type == X86_OP_REG and d.reg == s.reg:
            st = fn.flag_stores(a, p[0], sz, a='(%s)0' % T, b='(%s)0' % T, r='(%s)0' % T) if (a in fn.need_vars or fn.force.get(a)) else ''
            return ('%s = 0; %s' % (de, st)).strip()
        op = {'add': '+', 'sub': '-', 'and': '&', 'or': '|', 'xor': '^', 'cmp': '-', 'test': '&', 'adc': '+', 'sbb': '-'}[m]
        if m in ('adc', 'sbb'):
            cin = fn.flag_expr(a, 'C')
            r = '(%s)(a %s b %s cin)' % (T, op, op)
            st = fn.flag_stores(a, 'EXPL', sz, extra={
                'C': ('(r < a || (cin && r == a))' if m == 'adc' else '(a < b || (cin && a == b))'),
                'O': ('((%s)(~(a ^ b) & (a ^ r)) < 0)' % ST[sz] if m == 'adc' else '((%s)((a ^ b) & (a ^ r)) < 0)' % ST[sz])})
            return '{ %s a = %s, b = %s; uint32_t cin = %s; %s r = %s; %s %s = r; }' % (T, de, se, cin, T, r, st, de)
        st = fn.flag_stores(a, p[0], sz)
        store = m not in ('cmp', 'test')
        if not st:
            if not store: return ';'
            if m in ('add', 'sub', 'and', 'or', 'xor'):
                return '%s %s= %s;' % (de, op, se)
        return '{ %s a = %s, b = %s, r = (%s)(a %s b); %s%s }' % (T, de, se, T, op, st + ' ' if st else '', ('%s = r;' % de) if store else '')
    if m in ('inc', 'dec'):
        d = ops[0]; sz = d.size; T = UT[sz]
        st = fn.flag_stores(a, 'INC' if m == 'inc' else 'DEC', sz)
        de = opexpr(d)
        if not st: return '%s%s;' % (de, '++' if m == 'inc' else '--')
        return '{ %s r = (%s)(%s %s 1); %s = r; %s }' % (T, T, de, '+' if m == 'inc' else '-', de, st)
    if m == 'neg':
        d = ops[0]; sz = d.size; T = UT[sz]; de = opexpr(d)
        st = fn.flag_stores(a, 'SUB', sz, a='a', b='b', r='r')
        if not st: return '%s = (%s)(0 - %s);' % (de, T, de)
        return '{ %s a = 0, b = %s, r = (%s)(a - b); %s %s = r; }' % (T, de, T, st, de)
    if m == 'not':
        d = ops[0]; return '%s = (%s)~%s;' % (opexpr(d), UT[d.size], opexpr(d))
    if m in ('shl', 'sal', 'shr', 'sar', 'rol', 'ror'):
        d = ops[0]; sz = d.size; T, S = UT[sz], ST[sz]; de = opexpr(d)
        if len(ops) == 1: cnt = '1'
        else:
            s = ops[1]
            cnt = 'n' if s.type == X86_OP_REG else str(s.imm & 31)
        cdecl = 'uint32_t n = c->cl & 31; ' if cnt == 'n' else ''
        bits = BITS[sz]
        if m in ('shl', 'sal'): r = '(%s)(a << %s)' % (T, cnt); cf = '((a >> (%d - %s)) & 1)' % (bits, cnt); of = '(((%s)r < 0) != (bool)%s)' % (S, cf)
        elif m == 'shr': r = '(%s)(a >> %s)' % (T, cnt); cf = '((a >> (%s - 1)) & 1)' % cnt; of = '((%s)a < 0)' % S
        elif m == 'sar': r = '(%s)((%s)a >> %s)' % (T, S, cnt); cf = '(((%s)a >> (%s - 1)) & 1)' % (S, cnt); of = '0'
        elif m == 'rol': r = '(%s)((a << (%s %% %d)) | (a >> ((%d - %s %% %d) %% %d)))' % (T, cnt, bits, bits, cnt, bits, bits); cf = '(r & 1)'; of = '0'
        else: r = '(%s)((a >> (%s %% %d)) | (a << ((%d - %s %% %d) %% %d)))' % (T, cnt, bits, bits, cnt, bits, bits); cf = '((%s)r < 0)' % S; of = '0'
        st = fn.flag_stores(a, 'EXPL', sz, extra={'C': cf, 'O': of})
        if not st and cnt != 'n' and m in ('shl', 'shr', 'sar', 'sal'):
            if m in ('shl', 'sal'): return '%s <<= %s;' % (de, cnt)
            if m == 'shr': return '%s >>= %s;' % (de, cnt)
            return '%s = (%s)((%s)%s >> %s);' % (de, T, S, de, cnt)
        if st and cnt == 'n': st = 'if (n) { %s }' % st
        return '{ %s%s a = %s; %s r = %s; %s %s = r; }' % (cdecl, T, de, T, r, st, de)
    if m == 'imul':
        if len(ops) == 1:
            s = ops[0]
            if s.size != 4: raise Unsupported('imul8/16')
            st = fn.flag_stores(a, 'EXPL', 4, r='c->eax', extra={'C': '((int32_t)c->eax >> 31) != (int32_t)c->edx', 'O': '((int32_t)c->eax >> 31) != (int32_t)c->edx'})
            return '{ int64_t r = (int64_t)(int32_t)c->eax * (int32_t)%s; c->eax = (uint32_t)r; c->edx = (uint32_t)(r >> 32); %s }' % (opexpr(s), st)
        if len(ops) == 2: d, s1, s2 = ops[0], ops[0], ops[1]
        else: d, s1, s2 = ops
        if d.size == 2:
            return '%s = (uint16_t)((int16_t)%s * (int16_t)%s);' % (opexpr(d), opexpr(s1), opexpr(s2, 2))
        if d.size != 4: raise Unsupported('imul8')
        st = fn.flag_stores(a, 'EXPL', 4, r='(uint32_t)r', extra={'C': '(r != (int32_t)r)', 'O': '(r != (int32_t)r)'})
        if not st: return '%s = (uint32_t)((int32_t)%s * (int32_t)%s);' % (opexpr(d), opexpr(s1), opexpr(s2, 4))
        return '{ int64_t r = (int64_t)(int32_t)%s * (int32_t)%s; %s = (uint32_t)r; %s }' % (opexpr(s1), opexpr(s2, 4), opexpr(d), st)
    if m == 'mul':
        s = ops[0]
        if s.size != 4: raise Unsupported('mul8/16')
        st = fn.flag_stores(a, 'EXPL', 4, r='c->eax', extra={'C': 'c->edx != 0', 'O': 'c->edx != 0'})
        return '{ uint64_t r = (uint64_t)c->eax * %s; c->eax = (uint32_t)r; c->edx = (uint32_t)(r >> 32); %s }' % (opexpr(s), st)
    if m in ('div', 'idiv'):
        s = ops[0]
        if s.size == 4:
            if m == 'idiv':
                return '{ int64_t n = (int64_t)(((uint64_t)c->edx << 32) | c->eax); int32_t d = (int32_t)%s; c->eax = (uint32_t)(int32_t)(n / d); c->edx = (uint32_t)(int32_t)(n %% d); }' % opexpr(s)
            return '{ uint64_t n = ((uint64_t)c->edx << 32) | c->eax; uint32_t d = %s; c->eax = (uint32_t)(n / d); c->edx = (uint32_t)(n %% d); }' % opexpr(s)
        if s.size == 1:
            if m == 'idiv': return '{ int16_t n = (int16_t)c->ax; int8_t d = (int8_t)%s; c->al = (uint8_t)(n / d); c->ah = (uint8_t)(n %% d); }' % opexpr(s)
            return '{ uint16_t n = c->ax; uint8_t d = %s; c->al = (uint8_t)(n / d); c->ah = (uint8_t)(n %% d); }' % opexpr(s)
        raise Unsupported('div16')
    if m == 'cdq': return 'c->edx = (uint32_t)((int32_t)c->eax >> 31);'
    if m == 'cwde': return 'c->eax = (uint32_t)(int32_t)(int16_t)c->ax;'
    if m == 'cbw': return 'c->ax = (uint16_t)(int16_t)(int8_t)c->al;'
    if m == 'sahf':
        return fn.flag_stores(a, 'EXPL', 1, extra={'C': '(c->ah & 1)', 'Z': '((c->ah >> 6) & 1)', 'S': '((c->ah >> 7) & 1)'}) or ';'
    if m == 'stc': return fn.flag_stores(a, 'EXPL', 4, extra={'C': '1'}) or ';'
    if m == 'clc': return fn.flag_stores(a, 'EXPL', 4, extra={'C': '0'}) or ';'
    if m == 'cmc': return fn.flag_stores(a, 'EXPL', 4, extra={'C': '!(%s)' % fn.flag_expr(a, 'C')}) or ';'
    if m.startswith('set'):
        return '%s = (%s) ? 1 : 0;' % (opexpr(ops[0]), fn.cond_expr(a, cond_of(m, 'set')))
    if m in ('rep movsd', 'rep movsb', 'rep movsw', 'rep stosd', 'rep stosb', 'rep stosw', 'movsd', 'movsb', 'movsw', 'stosd', 'stosb', 'stosw'):
        return '%s(c);' % m.replace(' ', '_')
    if m in ('repne scasb', 'scasb', 'repe scasb'):
        st = fn.flag_stores(a, 'SUB', 1, a='c->al', b='last', r='(uint8_t)(c->al - last)')
        if m == 'scasb':
            return '{ uint8_t last = M8(c->edi); c->edi++; %s }' % st
        if m == 'repne scasb':
            return '{ uint8_t last = c->al; while (c->ecx) { c->ecx--; last = M8(c->edi); c->edi++; if (last == c->al) break; } %s }' % st
        return '{ uint8_t last = c->al; while (c->ecx) { c->ecx--; last = M8(c->edi); c->edi++; if (last != c->al) break; } %s }' % st
    if m == 'ret':
        n = ops[0].imm if ops else 0
        return 'c->esp += %d; return;' % (4 + n)
    if m == 'int3': return 'unsupported(c, 0x%x); return;' % a
    if m == 'call':
        op = ops[0]
        if op.type == X86_OP_IMM: return emit_call_target(op.imm, nxt)
        if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and (op.mem.disp & 0xffffffff) in imports:
            dll, name = imports[op.mem.disp & 0xffffffff]
            return 'PUSH(%s); call_native(c, M32(%s));  // %s!%s' % (hx(nxt), hx(op.mem.disp), dll, name)
        return '{ uint32_t t = %s; PUSH(%s); call_indirect(c, t); }' % (opexpr(op, 4), hx(nxt))
    if m == 'jmp':
        op = ops[0]
        if op.type == X86_OP_IMM:
            t = op.imm
            if t in fn.ins: return 'goto L_%06x;' % t
            if t in why: return '%s(c); return;  // tail call' % cname(t)
            return 'bad_jump(c, %s); return;' % hx(t)
        if is_jtab(ins):
            tg = jump_table(ins)
            idx = 'c->' + rn(op.mem.index)
            cases = ' '.join('case %d: goto L_%06x;' % (k, t) if t in fn.ins else 'case %d: %s(c); return;' % (k, cname(t)) for k, t in enumerate(tg))
            return 'switch (%s) { %s default: bad_switch(c, 0x%x); return; }' % (idx, cases, a)
        if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and (op.mem.disp & 0xffffffff) in imports:
            dll, name = imports[op.mem.disp & 0xffffffff]
            return 'call_native(c, M32(%s)); return;  // %s!%s' % (hx(op.mem.disp), dll, name)
        return 'jump_indirect(c, %s); return;' % opexpr(op, 4)
    if m.startswith('j'):
        if m in ('jecxz', 'jcxz'):
            cond = 'c->ecx == 0'
        else:
            cond = fn.cond_expr(a, cond_of(m, 'j'))
        t = ops[0].imm
        if t in fn.ins: return 'if (%s) goto L_%06x;' % (cond, t)
        if t in why: return 'if (%s) { %s(c); return; }' % (cond, cname(t))
        return 'if (%s) { bad_jump(c, %s); return; }' % (cond, hx(t))
    if m in ('loop', 'loopne', 'loope'):
        t = ops[0].imm
        cond = 'c->ecx != 0'
        if m == 'loopne': cond += ' && !(%s)' % fn.flag_expr(a, 'Z')
        if m == 'loope': cond += ' && (%s)' % fn.flag_expr(a, 'Z')
        return 'c->ecx--; if (%s) goto L_%06x;' % (cond, t)
    raise Unsupported(m)

# ---------------------------------------------------------------- generate
REPLACED = set()
for line in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'replaced.txt')):
    line = line.split('#')[0].strip()
    if line: REPLACED.add(int(line.split()[0], 16))

# wrapped functions: generated as f_XXXXXX_orig; src/patches.cpp defines
# f_XXXXXX, which can do extra work around a call to the original.
WRAPPED = set()
for line in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'wrapped.txt')):
    line = line.split('#')[0].strip()
    if line: WRAPPED.add(int(line.split()[0], 16))

print('compiling functions...')
compiled = []
warns = 0
for e in funcs:
    if e in REPLACED:
        compiled.append((e, '// %s: hand-written replacement in src/patches.cpp\n' % cname(e), 0))
        continue
    fn = Func(e)
    if not fn.ok:
        print('warning: function %x has bad path' % e)
    src = emit_func(fn)
    if e in WRAPPED:
        head = 'void %s(Cpu* c)' % cname(e)
        assert head in src, head
        src = src.replace(head, 'void %s_orig(Cpu* c)' % cname(e), 1)
        src = '// %s: wrapper in src/patches.cpp, original code below\n' % cname(e) + src
    if fn.warn:
        warns += len(fn.warn)
    compiled.append((e, src, len(fn.addrs)))
    if ('unsupported(c' in src or 'UNKNOWN FLAG' in src) and why[e] in ('call', 'entry'):
        print('  problem in strong function %x' % e)
print('unknown-flag consumers:', warns)
print('unsupported:', dict(unsupported))

with open(os.path.join(OUT, 'funcs.h'), 'w') as f:
    f.write('// Generated by tools/recomp.py - do not edit\n#pragma once\n#include "../src/cpu.h"\n\n')
    for e, _, _ in compiled: f.write('void %s(Cpu* c);\n' % cname(e))
    for e in sorted(WRAPPED): f.write('void %s_orig(Cpu* c);   // original code of a wrapped function\n' % cname(e))

# split into files of ~6000 instructions
chunk, n, idx = [], 0, 0
def flush():
    global chunk, n, idx
    if not chunk: return
    with open(os.path.join(OUT, 'code_%02d.cpp' % idx), 'w') as f:
        f.write('// Generated by tools/recomp.py from thereap.exe - do not edit\n#include "funcs.h"\n\n')
        f.write('\n'.join(chunk))
    idx += 1; chunk = []; n = 0
for e, src, cnt in compiled:
    chunk.append(src); n += cnt
    if n > 6000: flush()
flush()
print('code files:', idx)

# stubs: entries that native code may call. Skip ones overlapping a previous stub.
# Stubs: guest functions whose address is taken (callbacks, vtables, handler
# tables) get "call bridge_entry" written at their original address, so that
# native code can call them. Writing a stub destroys 5 bytes of .text, which
# must not be data the game reads (switch tables live in .text), so stubs go
# only where a real function surely starts.
jt_extent = {}
strong_cover = set()
imm_from_strong = set()   # addresses used as immediates by real code (push offset callback)
for e in strong:
    for a in Func(e).addrs:
        ins = dis(a)
        strong_cover.update(range(a, a + ins.size))
        if ins.mnemonic != 'call':
            for op in ins.operands:
                if op.type == X86_OP_IMM: imm_from_strong.add(op.imm & 0xffffffff)
# size of byte tables read by real code: "cmp idx, N / ja / mov cl, [idx + table]"
table_size = {}
for e in funcs:
    addrs = Func(e).addrs
    for k, a in enumerate(addrs):
        ins = dis(a)
        for op in ins.operands:
            if op.type == X86_OP_MEM and TS <= (op.mem.disp & 0xffffffff) < TE and not is_jtab(ins):
                t = op.mem.disp & 0xffffffff
                idx = op.mem.base or op.mem.index
                size = 256
                for b in addrs[max(0, k - 6):k][::-1]:
                    p = dis(b)
                    if p.mnemonic == 'cmp' and p.operands[0].type == X86_OP_REG and p.operands[1].type == X86_OP_IMM \
                            and rn(p.operands[0].reg) == rn(idx):
                        size = p.operands[1].imm + 1; break
                table_size[t] = max(table_size.get(t, 0), size)
        if ins.mnemonic == 'jmp' and is_jtab(ins):
            jt_extent[ins.operands[0].mem.disp & 0xffffffff] = 4 * len(jump_table(ins))
def stub_ok(e):
    if e in strong: return True
    if e % 16: return False                                  # MSVC aligns functions to 16
    if any(a in strong_cover for a in range(e, e + 5)): return False
    if any(t - 5 < e < t + n for t, n in jt_extent.items()): return False
    if img[e - BASE] == 0 and img[e - BASE + 1] == 0: return False
    if e in imm_from_strong: return True
    if any(r <= e < r + table_size.get(r, 256) and r not in strong_cover for r in text_data_refs): return False
    return True
stub_list = []
last = 0
for e in sorted(taken | {ENTRY}):
    if e < last + 5 or not stub_ok(e): continue
    stub_list.append(e); last = e
print('stubs:', len(stub_list))

with open(os.path.join(OUT, 'functable.cpp'), 'w') as f:
    f.write('// Generated by tools/recomp.py - do not edit\n#include "funcs.h"\n#include "../src/runtime.h"\n\n')
    f.write('const FuncEntry g_funcTable[] = {\n')
    for e, _, _ in compiled: f.write('    {0x%x, %s},\n' % (e, cname(e)))
    f.write('};\nconst unsigned g_funcCount = %d;\n\n' % len(compiled))
    f.write('const uint32_t g_stubTable[] = {\n')
    for i in range(0, len(stub_list), 8):
        f.write('    ' + ', '.join('0x%x' % s for s in stub_list[i:i+8]) + ',\n')
    f.write('};\nconst unsigned g_stubCount = %d;\n\n' % len(stub_list))
    f.write('const ImportEntry g_importTable[] = {\n')
    for slot in sorted(imports):
        dll, name = imports[slot]
        f.write('    {0x%x, "%s", "%s"},\n' % (slot, dll, name))
    f.write('};\nconst unsigned g_importCount = %d;\n' % len(imports))
    f.write('const uint32_t g_entryPoint = 0x%x;\n' % ENTRY)

with open(os.path.join(OUT, 'image_data.cpp'), 'w') as f:
    f.write('// Generated by tools/recomp.py - initialized data of thereap.exe\n#include "../src/runtime.h"\n\n')
    secs = []
    for s in pe.sections:
        nm = s.Name.rstrip(b'\0').decode()
        if nm in ('.rsrc',): continue
        data = s.get_data()[:min(s.SizeOfRawData, s.Misc_VirtualSize)]
        data = data.rstrip(b'\0')
        var = 'sec_' + nm.strip('.')
        f.write('static const unsigned char %s[%d] = {\n' % (var, max(1, len(data))))
        for i in range(0, len(data), 32):
            f.write(''.join('%d,' % b for b in data[i:i+32]) + '\n')
        if not data: f.write('0\n')
        f.write('};\n')
        secs.append((BASE + s.VirtualAddress, var, len(data)))
    f.write('\nconst ImageSection g_imageSections[] = {\n')
    for va, var, ln in secs: f.write('    {0x%x, %s, %d},\n' % (va, var, ln))
    f.write('};\nconst unsigned g_imageSectionCount = %d;\n' % len(secs))
    f.write('const uint32_t g_imageBase = 0x%x;\nconst uint32_t g_imageSize = 0x%x;\n' % (BASE, pe.OPTIONAL_HEADER.SizeOfImage))
    f.write('const uint32_t g_textStart = 0x%x;\nconst uint32_t g_textEnd = 0x%x;\n' % (TS, TE))
print('done')
