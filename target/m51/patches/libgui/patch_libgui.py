#!/usr/bin/env python3
"""No-op the BufferQueue generation-number mismatch check in libgui.so.

The S23 (One UI 9 / Android 17) libgui enforces
    buffer->getGenerationNumber() != mCore->mGenerationNumber
in both BufferQueueProducer::attachBuffer and BufferQueueConsumer::attachBuffer.
Old vendor OMX codecs (OMX.qcom.video.decoder.avc) trip that check and fail
HW video decode.  Instead of removing the legacy OMX AVC codecs (losing HW
acceleration), neutralize the conditional branch into the error block.

Locates everything by ELF symbol + rodata string xref, so it works on the
stripped firmware binary at build time regardless of exact offsets.
"""
import struct
import sys

TARGET_STR = b"attachBuffer: generation number mismatch"
NOP = 0xD503201F


def u16(b, o): return struct.unpack_from('<H', b, o)[0]
def u32(b, o): return struct.unpack_from('<I', b, o)[0]
def u64(b, o): return struct.unpack_from('<Q', b, o)[0]


def sext(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


class Elf64:
    def __init__(self, data):
        self.d = data
        if data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
            raise ValueError('not a little-endian ELF64 file')
        e_shoff = u64(data, 0x28)
        e_shentsize = u16(data, 0x3a)
        e_shnum = u16(data, 0x3c)
        e_shstrndx = u16(data, 0x3e)
        self.sh = []
        for i in range(e_shnum):
            o = e_shoff + i * e_shentsize
            self.sh.append(dict(
                name_off=u32(data, o), type=u32(data, o + 4), flags=u64(data, o + 8),
                addr=u64(data, o + 16), off=u64(data, o + 24), size=u64(data, o + 32),
                link=u32(data, o + 40), info=u32(data, o + 44), align=u64(data, o + 48),
                entsize=u64(data, o + 56)))
        shstr = self.sh[e_shstrndx]
        for s in self.sh:
            end = data.find(b'\0', shstr['off'] + s['name_off'])
            s['name'] = data[shstr['off'] + s['name_off']:end].decode('latin1')
        self.text = next((s for s in self.sh if s['name'] == '.text'), None)
        self.syms = self._read_syms()

    def _read_syms(self):
        out = []
        for s in self.sh:
            if s['type'] not in (2, 11) or s['entsize'] != 24:  # SYMTAB / DYNSYM
                continue
            strtab = self.sh[s['link']]
            n = s['size'] // 24
            for i in range(n):
                o = s['off'] + i * 24
                st_name = u32(self.d, o)
                st_info = self.d[o + 4]
                st_shndx = u16(self.d, o + 6)
                st_value = u64(self.d, o + 8)
                st_size = u64(self.d, o + 16)
                if st_name == 0 or st_shndx == 0 or st_value == 0:
                    continue
                end = self.d.find(b'\0', strtab['off'] + st_name)
                name = self.d[strtab['off'] + st_name:end].decode('latin1', 'replace')
                if (st_info & 0xf) == 2:  # STT_FUNC
                    out.append((name, st_value, st_size))
        # dedupe by (addr,name)
        seen = set()
        uniq = []
        for x in out:
            if (x[0], x[1]) not in seen:
                seen.add((x[0], x[1])); uniq.append(x)
        return uniq

    def va_to_off(self, va):
        for s in self.sh:
            if s['addr'] and s['addr'] <= va < s['addr'] + s['size'] and s['type'] != 8:
                return s['off'] + (va - s['addr'])
        return None

    def off_to_va(self, off):
        for s in self.sh:
            if s['addr'] and s['off'] <= off < s['off'] + s['size'] and s['type'] != 8:
                return s['addr'] + (off - s['off'])
        return None


def decode_branch(pc, insn):
    """Return (kind, target) for control-flow instructions, else None."""
    if (insn & 0xFF000010) == 0x54000000:  # B.cond
        imm = sext((insn >> 5) & 0x7FFFF, 19) << 2
        return ('cond', pc + imm)
    if (insn & 0x7E000000) == 0x34000000:  # CBZ / CBNZ
        imm = sext((insn >> 5) & 0x7FFFF, 19) << 2
        return ('cond', pc + imm)
    if (insn & 0x7E000000) == 0x36000000:  # TBZ / TBNZ
        imm = sext((insn >> 5) & 0x3FFF, 14) << 2
        return ('cond', pc + imm)
    if (insn & 0xFC000000) == 0x14000000:  # B
        imm = sext(insn & 0x3FFFFFF, 26) << 2
        return ('b', pc + imm)
    if (insn & 0xFFFFFC1F) == 0xD65F0000:  # RET
        return ('term', None)
    if (insn & 0xFFFFFC1F) == 0xD61F0000:  # BR
        return ('term', None)
    return None


def is_terminator(insn):
    d = decode_branch(0, insn)
    return d is not None and d[0] in ('b', 'term')


def find_xrefs(e, ranges):
    """Addresses of instructions that materialize an address inside any
    allowed string range (ADR / ADRP+ADD / ADRP+LDR / LDR literal)."""
    t = e.text
    if not t:
        return []
    def hit(a):
        return any(lo <= a <= hi for lo, hi in ranges)
    xrefs = []
    adrp_regs = {}
    start, end = t['addr'], t['addr'] + t['size']
    for pc in range(start, end, 4):
        insn = u32(e.d, t['off'] + (pc - start))
        adrp_regs = {r: v for r, v in adrp_regs.items() if pc - v[0] <= 16}
        if (insn & 0x9F000000) == 0x90000000:  # ADRP
            immlo = (insn >> 29) & 3
            immhi = (insn >> 5) & 0x7FFFF
            val = sext((immhi << 2) | immlo, 21) << 12
            rd = insn & 31
            adrp_regs[rd] = (pc, (pc & ~0xFFF) + val)
        elif (insn & 0x9F000000) == 0x10000000:  # ADR
            immlo = (insn >> 29) & 3
            immhi = (insn >> 5) & 0x7FFFF
            if hit(pc + sext((immhi << 2) | immlo, 21)):
                xrefs.append(pc)
        elif (insn & 0xFF800000) == 0x91000000:  # ADD (imm, 64-bit)
            imm12 = (insn >> 10) & 0xFFF
            rn = (insn >> 5) & 31
            if rn in adrp_regs and hit(adrp_regs[rn][1] + imm12):
                xrefs.append(adrp_regs[rn][0])
        elif (insn & 0xFFC00000) == 0xF9400000:  # LDR Xt, [Xn, #imm]
            imm12 = (insn >> 10) & 0xFFF
            rn = (insn >> 5) & 31
            if rn in adrp_regs and hit(adrp_regs[rn][1] + imm12 * 8):
                xrefs.append(adrp_regs[rn][0])
        elif (insn & 0xBF000000) == 0x18000000:  # LDR literal (32/64/x)
            if (insn >> 30) == 1:
                imm = sext((insn >> 5) & 0x7FFFF, 19) << 2
                lit = pc + imm
                off = e.va_to_off(lit)
                if off is not None and hit(u64(e.d, off)):
                    xrefs.append(pc)
    return sorted(set(xrefs))


def find_patch_in_func(e, fn_start, fn_end, xref):
    """Find conditional branch whose target or fallthrough block contains xref."""
    candidates = []
    for pc in range(fn_start, fn_end, 4):
        insn = u32(e.d, e.va_to_off(pc))
        d = decode_branch(pc, insn)
        if not d or d[0] != 'cond':
            continue
        target = d[1]
        if not (fn_start <= target < fn_end):
            continue
        # case 1: target block (forward branch) contains xref
        if target <= xref:
            ok = True
            for q in range(target, xref, 4):
                if is_terminator(u32(e.d, e.va_to_off(q))):
                    ok = False; break
            if ok:
                candidates.append((pc, 'nop', target))
                continue
        # case 2: fallthrough block contains xref
        if pc + 4 <= xref:
            ok = True
            for q in range(pc + 4, xref, 4):
                if is_terminator(u32(e.d, e.va_to_off(q))):
                    ok = False; break
            if ok:
                candidates.append((pc, 'b', target))
    return candidates


def main(argv):
    if len(argv) < 2:
        print('usage: patch_libgui.py <libgui.so>', file=sys.stderr)
        return 2
    path = argv[1]
    with open(path, 'rb') as f:
        data = bytearray(f.read())
    e = Elf64(bytes(data))
    if not e.text:
        print('no .text section', file=sys.stderr)
        return 1
    # find string occurrences; allow the format string to be prefixed/suffixed
    # inside a larger NUL-terminated literal (Samsung does this).
    ranges = []
    idx = 0
    while True:
        idx = data.find(TARGET_STR, idx)
        if idx < 0:
            break
        start_off = data.rfind(b'\0', 0, idx) + 1
        end_off = data.find(b'\0', idx + len(TARGET_STR))
        if end_off < 0:
            end_off = idx + len(TARGET_STR)
        lo = e.off_to_va(start_off)
        hi = e.off_to_va(end_off - 1)
        if lo is not None and hi is not None:
            ranges.append((lo, hi))
        idx += 1
    if not ranges:
        print('target string not found', file=sys.stderr)
        return 1
    print(f'string ranges: {[(hex(a), hex(b)) for a, b in ranges]}')
    xrefs = find_xrefs(e, ranges)
    xrefs = sorted(set(xrefs))
    print(f'string xrefs: {[hex(x) for x in xrefs]}')
    if not e.syms:
        print('no symbols found', file=sys.stderr)
        return 1
    starts = sorted(set(v for _, v, _ in e.syms))
    def sym_end(start, size):
        if size:
            return start + size
        nxt = [v for v in starts if v > start]
        return nxt[0] if nxt else e.text['addr'] + e.text['size']

    # prefer functions whose name mentions attachBuffer; fall back to any
    # containing FUNC symbol for an xref if the stripped symbol table lacks it.
    targets = []
    covered = set()
    for name, start, size in e.syms:
        if 'attachBuffer' not in name:
            continue
        end = sym_end(start, size)
        fx = [x for x in xrefs if start <= x < end]
        if fx:
            targets.append((name, start, end, fx)); covered.update(fx)
    for x in xrefs:
        if x in covered:
            continue
        containing = [(n, s, sym_end(s, z)) for n, s, z in e.syms if s <= x < sym_end(s, z)]
        if containing:
            n, s, en = max(containing, key=lambda t: t[1])
            print(f'note: xref {hex(x)} not in an attachBuffer symbol; using {n}')
            targets.append((n, s, en, [x]))

    # Global fallback for cold/outlined blocks whose xref is outside any
    # symbol: find the nearest preceding conditional branch whose target
    # block (no terminator up to xref) or fallthrough block contains xref.
    covered2 = set()
    for _, _, _, fx in targets:
        covered2.update(fx)
    t = e.text
    all_branches = []
    for pc in range(t['addr'], t['addr'] + t['size'], 4):
        insn = u32(e.d, t['off'] + (pc - t['addr']))
        d = decode_branch(pc, insn)
        if d and d[0] == 'cond':
            all_branches.append((pc, d[1]))
    extra = []
    for x in xrefs:
        if x in covered2:
            continue
        best = []
        for pc, target in all_branches:
            if target <= x and x - target <= 0x800:
                ok = True
                for q in range(target, x, 4):
                    if is_terminator(u32(e.d, t['off'] + (q - t['addr']))):
                        ok = False; break
                if ok:
                    best.append((x - target, pc, 'nop', target))
            if pc + 4 <= x and x - (pc + 4) <= 0x800:
                ok = True
                for q in range(pc + 4, x, 4):
                    if is_terminator(u32(e.d, t['off'] + (q - t['addr']))):
                        ok = False; break
                if ok:
                    best.append((x - (pc + 4), pc, 'b', target))
        if best:
            best.sort()
            extra.append(('fallback', best[0][1], best[0][2], best[0][3], x))

    patched = 0
    patched_xrefs = set()
    for name, start, end, fx in targets:
        for x in fx:
            cands = find_patch_in_func(e, start, end, x)
            uniq = []
            for c in cands:
                if c not in uniq: uniq.append(c)
            print(f'{name} @{hex(start)}: xref {hex(x)} candidates {[(hex(a), k, hex(t)) for a,k,t in uniq]}')
            if len(uniq) != 1:
                continue
            pc, kind, target = uniq[0]
            off = e.va_to_off(pc)
            if kind == 'nop':
                new = NOP
            else:
                offsite = ((target - pc) >> 2) & 0x3FFFFFF
                new = 0x14000000 | offsite
            struct.pack_into('<I', data, off, new)
            patched += 1
            patched_xrefs.add(x)
            print(f'  patched {hex(pc)} ({kind}) -> {hex(new)}')
    for label, pc, kind, target, x in extra:
        off = e.va_to_off(pc)
        if kind == 'nop':
            new = NOP
        else:
            offsite = ((target - pc) >> 2) & 0x3FFFFFF
            new = 0x14000000 | offsite
        struct.pack_into('<I', data, off, new)
        patched += 1
        patched_xrefs.add(x)
        print(f'  fallback patched {hex(pc)} ({kind}) for xref {hex(x)} -> {hex(new)}')

    missing = [x for x in xrefs if x not in patched_xrefs]
    if missing:
        print(f'unpatched xrefs: {[hex(x) for x in missing]}', file=sys.stderr)
        return 1
    if patched == 0:
        print('no patches applied', file=sys.stderr)
        return 1
    with open(path, 'wb') as f:
        f.write(data)
    print(f'patched {patched} branch(es)')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
