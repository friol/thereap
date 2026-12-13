"""Extracts the resources of thereap.exe into an .rc script plus files.
Usage: py extract_res.py <thereap.exe> <output dir>"""
import sys, os, struct
import pefile

EXE, OUT = sys.argv[1], sys.argv[2]
os.makedirs(os.path.join(OUT, 'res'), exist_ok=True)
pe = pefile.PE(EXE)
if pe.FILE_HEADER.TimeDateStamp != 0x349F9A83 or pe.OPTIONAL_HEADER.SizeOfImage != 0x1B5000:
    sys.exit('%s is not the original thereap.exe (23/12/1997). Is it the port itself?' % EXE)

def get(entry):
    d = entry.directory.entries[0].data.struct
    return pe.get_data(d.OffsetToData, d.Size)

res = {}
for t in pe.DIRECTORY_ENTRY_RESOURCE.entries:
    for e in t.directory.entries:
        res[(t.id, e.id)] = get(e)

def rcstr(s):
    return '"' + s.replace('\\', '\\\\').replace('"', '""') + '"'

def read_sz_or_ord(b, o):
    w = struct.unpack_from('<H', b, o)[0]
    if w == 0xFFFF: return struct.unpack_from('<H', b, o + 2)[0], o + 4
    if w == 0: return '', o + 2
    s = []
    while True:
        w = struct.unpack_from('<H', b, o)[0]; o += 2
        if w == 0: break
        s.append(chr(w))
    return ''.join(s), o

def align4(o): return (o + 3) & ~3

CLASSES = {0x80: 'BUTTON', 0x81: 'EDIT', 0x82: 'STATIC', 0x83: 'LISTBOX', 0x84: 'SCROLLBAR', 0x85: 'COMBOBOX'}

def dialog(rid, b):
    sig = struct.unpack_from('<HH', b, 0)
    if sig == (1, 0xFFFF):
        helpid, exstyle, style, n, x, y, cx, cy = struct.unpack_from('<IIIHhhhh', b, 4)
        o = 26
        menu, o = read_sz_or_ord(b, o)
        cls, o = read_sz_or_ord(b, o)
        title, o = read_sz_or_ord(b, o)
        lines = ['%d DIALOGEX %d, %d, %d, %d' % (rid, x, y, cx, cy), 'STYLE 0x%08x' % style]
        if exstyle: lines.append('EXSTYLE 0x%08x' % exstyle)
        if title: lines.append('CAPTION ' + rcstr(title))
        if style & 0x48:
            pt, weight, italic, charset = struct.unpack_from('<HHBB', b, o); o += 6
            face, o = read_sz_or_ord(b, o)
            lines.append('FONT %d, %s, %d, %d, %d' % (pt, rcstr(face), weight, italic, charset))
        lines.append('BEGIN')
        for i in range(n):
            o = align4(o)
            hid, ex, st, x, y, cx, cy, cid = struct.unpack_from('<IIIhhhhI', b, o); o += 24
            cl, o = read_sz_or_ord(b, o)
            tx, o = read_sz_or_ord(b, o)
            extra = struct.unpack_from('<H', b, o)[0]; o += 2 + extra
            cl = CLASSES.get(cl, cl) if isinstance(cl, int) else cl
            txt = rcstr(tx) if isinstance(tx, str) else str(tx)
            if cl == 'STATIC' and (st & 0x1f) == 0x0e:
                st |= 0x40   # SS_REALSIZECONTROL: scale the picture with the dialog (high DPI)
            lines.append('    CONTROL %s, %d, %s, 0x%08x, %d, %d, %d, %d%s' % (
                txt, -1 if cid in (0xFFFF, 0xFFFFFFFF) else cid, rcstr(cl), st, x, y, cx, cy, (', 0x%08x' % ex) if ex else ''))
        lines.append('END')
        return '\n'.join(lines)
    style, exstyle, n, x, y, cx, cy = struct.unpack_from('<IIHhhhh', b, 0)
    o = 18
    menu, o = read_sz_or_ord(b, o)
    cls, o = read_sz_or_ord(b, o)
    title, o = read_sz_or_ord(b, o)
    lines = ['%d DIALOG %d, %d, %d, %d' % (rid, x, y, cx, cy), 'STYLE 0x%08x' % style]
    if exstyle: lines.append('EXSTYLE 0x%08x' % exstyle)
    if title: lines.append('CAPTION ' + rcstr(title))
    if style & 0x40:  # DS_SETFONT
        pt = struct.unpack_from('<H', b, o)[0]; o += 2
        face, o = read_sz_or_ord(b, o)
        lines.append('FONT %d, %s' % (pt, rcstr(face)))
    lines.append('BEGIN')
    for i in range(n):
        o = align4(o)
        st, ex, x, y, cx, cy, cid = struct.unpack_from('<IIhhhhH', b, o); o += 18
        cl, o = read_sz_or_ord(b, o)
        tx, o = read_sz_or_ord(b, o)
        extra = struct.unpack_from('<H', b, o)[0]; o += 2 + extra
        cl = CLASSES.get(cl, cl) if isinstance(cl, int) else cl
        txt = rcstr(tx) if isinstance(tx, str) else str(tx)
        if cl == 'STATIC' and (st & 0x1f) == 0x0e:
            st |= 0x40   # SS_REALSIZECONTROL: scale the picture with the dialog (high DPI)
        lines.append('    CONTROL %s, %d, %s, 0x%08x, %d, %d, %d, %d%s' % (
            txt, -1 if cid in (0xFFFF, 0xFFFFFFFF) else cid, rcstr(cl), st, x, y, cx, cy, (', 0x%08x' % ex) if ex else ''))
    lines.append('END')
    return '\n'.join(lines)

rc = ['// Resources extracted from thereap.exe by tools/extract_res.py', '#include <windows.h>', '']
# bitmaps
for (t, i), b in res.items():
    if t == 2:
        hdr_size = struct.unpack_from('<I', b, 0)[0]
        bpp = struct.unpack_from('<H', b, 14)[0]
        clr = struct.unpack_from('<I', b, 32)[0] or (1 << bpp if bpp <= 8 else 0)
        off = 14 + hdr_size + clr * 4
        fn = 'res/bitmap_%d.bmp' % i
        open(os.path.join(OUT, fn), 'wb').write(b'BM' + struct.pack('<IHHI', 14 + len(b), 0, 0, off) + b)
        rc.append('%d BITMAP "%s"' % (i, fn))
# icons: group 14 -> ico file built from RT_ICON 3
for (t, i), b in res.items():
    if t == 14:
        _, typ, cnt = struct.unpack_from('<HHH', b, 0)
        entries, blobs = [], []
        for k in range(cnt):
            w, h, cc, r, planes, bc, size, nid = struct.unpack_from('<BBBBHHIH', b, 6 + k * 14)
            entries.append((w, h, cc, r, planes, bc, size)); blobs.append(res[(3, nid)])
        out = struct.pack('<HHH', 0, 1, cnt)
        off = 6 + 16 * cnt
        for (w, h, cc, r, planes, bc, size), bl in zip(entries, blobs):
            out += struct.pack('<BBBBHHII', w, h, cc, r, planes, bc, len(bl), off); off += len(bl)
        out += b''.join(blobs)
        fn = 'res/icon_%d.ico' % i
        open(os.path.join(OUT, fn), 'wb').write(out)
        rc.append('%d ICON "%s"' % (i, fn))
rc.append('')
for (t, i), b in sorted(res.items()):
    if t == 5:
        rc.append(dialog(i, b)); rc.append('')
open(os.path.join(OUT, 'thereap.rc'), 'w').write('\n'.join(rc) + '\n')
print('\n'.join(rc))
