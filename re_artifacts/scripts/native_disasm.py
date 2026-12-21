#!/usr/bin/env python3
"""Annotated AArch64 disassembly for libnative-lib.so key functions.
Resolves: PLT imports (via .rela.plt), internal call targets (dynsym),
adrp/add string references into .rodata, and immediate constants.
Outputs re_artifacts/ghidra/<func>.asm.txt + native_xrefs.json"""
import struct, os, json
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import *
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SO = os.path.join(ROOT, "re_artifacts/native/libnative-lib.so.arm64")
OUT = os.path.join(ROOT, "re_artifacts/ghidra"); os.makedirs(OUT, exist_ok=True)
data = open(SO,'rb').read()

def u32(o): return struct.unpack_from('<I', data, o)[0]
def u64(o): return struct.unpack_from('<Q', data, o)[0]
def u16(o): return struct.unpack_from('<H', data, o)[0]

# sections from readelf layout (verified): parse section headers
shoff = u64(0x28); shentsize = u16(0x3a); shnum = u16(0x3c); shstrndx = u16(0x3e)
secs = []
for i in range(shnum):
    name_off, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from('<IIQQQQIIQQ', data, shoff+i*shentsize)
    secs.append(dict(name_off=name_off, type=typ, flags=flags, addr=addr, offset=off, size=size, link=link, info=info, entsize=entsize))
strtab = secs[shstrndx]
def secname(s):
    b = strtab['offset']+s['name_off']; e = data.find(b'\x00', b)
    return data[b:e].decode()
for s in secs: s['name'] = secname(s)
byname = {s['name']: s for s in secs}
def va_to_off(va):
    for s in secs:
        if s['addr'] <= va < s['addr']+s['size'] and s['type'] != 8:
            return s['offset'] + (va - s['addr'])
    return None
def cstr_at(va, maxlen=120):
    o = va_to_off(va)
    if o is None: return None
    e = data.find(b'\x00', o, o+maxlen)
    if e == -1: return None
    try:
        s = data[o:e].decode('utf-8')
    except Exception:
        return None
    if all(32 <= ord(c) < 127 or c in '\n\t' for c in s) and len(s) >= 2:
        return s
    return None

# dynsym
dynsym = byname['.dynsym']; dynstr = byname['.dynstr']
def symname(st_name):
    noff = dynstr['offset'] + st_name
    e = data.find(b'\x00', noff)
    return data[noff:e].decode()
symbols = []  # (addr, size, name)
for i in range(dynsym['size']//24):
    base = dynsym['offset']+i*24
    sti, info, other = data[base], data[base+1], data[base+2]
    shndx = u16(base+6); value = u64(base+8); size = u64(base+16)
    if value and size:
        symbols.append((value, size, symname(u32(base))))
symbols.sort()
def func_at(addr):
    for a, sz, n in symbols:
        if a <= addr < a+sz: return n, addr-a
    return None, None

# PLT map
rela_plt = byname['.rela.plt']; plt = byname['.plt']
plt_map = {}
for i in range(rela_plt['size']//24):
    base = rela_plt['offset']+i*24
    r_offset = u64(base); r_info = u64(base+8); sym = r_info >> 32
    stub = plt['addr'] + 32 + i*16  # PLT0 is 32 bytes on aarch64
    plt_map[stub] = symname(u32(dynsym['offset']+sym*24))

md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN); md.detail = True

TARGETS = [
 ("sub_67914_range", 0x67914, 0x6a038-0x67914),
 ("sub_69228_range", 0x69228, 1400),
 ("sub_66128_range", 0x66128, 700),
 ("Java_com_android_vending_networking_Baker_merge",),
 ("Java_com_android_vending_networking_PlaylistCipher_open",),
 ("Java_com_android_vending_networking_PlaylistCipher_seal",),
 ("_Z18AesDecrypt_decryptRKNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE",),
 ("JNI_OnLoad",),
 ("_ZN10AntiTamper10isTamperedEP7_JNIEnvP8_jobject",),
 ("_ZN15AntiTamperSpace14isLiveTvDeviceEP7_JNIEnvP8_jobject",),
]
sym_by_name = {n:(a,sz) for a,sz,n in symbols}
xref_report = {}
for entry in TARGETS:
    if len(entry)==3:
        tname, start, size = entry
    else:
        (tname,) = entry
        if tname not in sym_by_name:
            print("MISSING", tname); continue
        start, size = sym_by_name[tname]
    off = va_to_off(start)
    code = data[off:off+size]
    lines = [f"# {tname}  va=0x{start:x} size={size} fileoff=0x{off:x}"]
    regs = {}
    xrefs = []
    for ins in md.disasm(code, start):
        ann = []
        ops = ins.operands
        # track adrp/add
        if ins.id == ARM64_INS_ADRP and len(ops)==2 and ops[1].type==ARM64_OP_IMM:
            regs[ins.reg_name(ops[0].reg)] = ops[1].imm
        elif ins.id == ARM64_INS_ADD and len(ops)>=3 and ops[1].type==ARM64_OP_REG and ops[2].type==ARM64_OP_IMM:
            src = ins.reg_name(ops[1].reg)
            if src in regs:
                val = regs[src] + ops[2].imm
                regs[ins.reg_name(ops[0].reg)] = val
                s = cstr_at(val)
                if s is not None:
                    ann.append(f"-> str@{val:#x} {s!r}")
                    xrefs.append({"func": tname, "insn": hex(ins.address), "va": hex(val), "str": s})
                else:
                    fn,_ = func_at(val)
                    if fn: ann.append(f"-> {fn}")
        elif ins.id == ARM64_INS_BL and ops and ops[0].type==ARM64_OP_IMM:
            t = ops[0].imm
            if t in plt_map: ann.append(f"-> PLT {plt_map[t]}")
            else:
                fn, doff = func_at(t)
                ann.append(f"-> {fn}+{doff}" if fn else f"-> sub_{t:x}")
        elif ins.id in (ARM64_INS_MOV, ARM64_INS_MOVZ, ARM64_INS_MOVK) and len(ops)>=2 and ops[-1].type==ARM64_OP_IMM:
            if ops[-1].imm >= 0x1000:
                ann.append(f"imm={ops[-1].imm:#x} ({ops[-1].imm})")
        elif ins.id == ARM64_INS_LDR and len(ops)>=2 and ops[1].type==ARM64_OP_MEM and ops[1].mem.base==0:
            ann.append(f"[literal {ops[1].mem.disp:#x}]")
        lines.append(f"0x{ins.address:06x}: {ins.mnemonic:8s} {ins.op_str:42s} {'; '.join(ann)}")
    xref_report[tname] = xrefs
    safe = tname[:60].replace('/','_')
    open(os.path.join(OUT, safe+".asm.txt"),'w').write("\n".join(lines)+"\n")
    print(f"{tname}: {len(lines)-1} insns, {len(xrefs)} str xrefs -> {safe}.asm.txt")
json.dump(xref_report, open(os.path.join(OUT,"native_xrefs.json"),'w'), indent=1)
# PLT dump
with open(os.path.join(ROOT,"re_artifacts/meta/native_plt_map.txt"),'w') as f:
    for stub in sorted(plt_map): f.write(f"0x{stub:x} {plt_map[stub]}\n")
print("plt entries:", len(plt_map))
