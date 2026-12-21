#!/usr/bin/env python3
"""Disassemble helper functions (by .eh_frame FDE boundaries) called from
seal/open/AesDecrypt/merge paths, with PLT + string + literal-pool annotations.
Also dumps FDE function map to re_artifacts/ghidra/function_map.txt"""
import struct, os, re, subprocess, json
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import *
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SO = os.path.join(ROOT, "re_artifacts/native/libnative-lib.so.arm64")
OUT = os.path.join(ROOT, "re_artifacts/ghidra"); os.makedirs(OUT, exist_ok=True)
data = open(SO,'rb').read()
def u32(o): return struct.unpack_from('<I', data, o)[0]
def u64(o): return struct.unpack_from('<Q', data, o)[0]
def u16(o): return struct.unpack_from('<H', data, o)[0]

# FDE boundaries via readelf
txt = subprocess.run(["readelf","-wF",SO], capture_output=True, text=True).stdout
fdes = []
for m in re.finditer(r"FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)", txt):
    fdes.append((int(m.group(1),16), int(m.group(2),16)))
fdes = sorted(set(fdes))
fde_by_start = {a:b for a,b in fdes}
def fde_at(addr):
    for a,b in fdes:
        if a <= addr < b: return a,b
    return None

# sections (hard parse again)
shoff=u64(0x28); shentsize=u16(0x3a); shnum=u16(0x3c); shstrndx=u16(0x3e)
secs=[]
for i in range(shnum):
    nm,typ,flags,addr,off,size,link,info,align,entsize = struct.unpack_from('<IIQQQQIIQQ', data, shoff+i*shentsize)
    secs.append(dict(name_off=nm,type=typ,flags=flags,addr=addr,offset=off,size=size,link=link,info=info,entsize=entsize))
strtab=secs[shstrndx]
for s in secs:
    b=strtab['offset']+s['name_off']; e=data.find(b'\x00',b); s['name']=data[b:e].decode()
byname={s['name']:s for s in secs}
def va_to_off(va):
    for s in secs:
        if s['addr']<=va<s['addr']+s['size'] and s['type']!=8: return s['offset']+(va-s['addr'])
    return None
def cstr_at(va, maxlen=160):
    o=va_to_off(va)
    if o is None: return None
    e=data.find(b'\x00',o,o+maxlen)
    if e==-1: return None
    try: s=data[o:e].decode('utf-8')
    except Exception: return None
    if len(s)>=2 and all(32<=ord(c)<127 or c in '\n\t' for c in s): return s
    return None

dynsym=byname['.dynsym']; dynstr=byname['.dynstr']
def symname(st_name):
    noff=dynstr['offset']+st_name; e=data.find(b'\x00',noff); return data[noff:e].decode()
symbols=[]
for i in range(dynsym['size']//24):
    base=dynsym['offset']+i*24
    shndx=u16(base+6); value=u64(base+8); size=u64(base+16)
    if value and size: symbols.append((value,size,symname(u32(base))))
symbols.sort()
def func_at(addr):
    for a,sz,n in symbols:
        if a<=addr<a+sz: return n, addr-a
    return None,None
rela_plt=byname['.rela.plt']; plt=byname['.plt']
plt_map={}
for i in range(rela_plt['size']//24):
    base=rela_plt['offset']+i*24
    sym=u64(base+8)>>32
    stub=plt['addr']+32+i*16
    plt_map[stub]=symname(u32(dynsym['offset']+sym*24))

with open(os.path.join(OUT,"function_map.txt"),'w') as f:
    for a,b in fdes:
        n,_=func_at(a)
        f.write(f"0x{a:x}..0x{b:x} size={b-a} {n or ''}\n")
print("FDEs:", len(fdes))

md=Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN); md.detail=True
def disasm_range(start, size, label):
    off=va_to_off(start); code=data[off:off+size]
    lines=[f"# {label} va=0x{start:x} size={size}"]
    regs={}
    for ins in md.disasm(code, start):
        ann=[]; ops=ins.operands
        if ins.id==ARM64_INS_ADRP and len(ops)==2 and ops[1].type==ARM64_OP_IMM:
            regs[ins.reg_name(ops[0].reg)]=ops[1].imm
        elif ins.id==ARM64_INS_ADD and len(ops)>=3 and ops[1].type==ARM64_OP_REG and ops[2].type==ARM64_OP_IMM:
            src=ins.reg_name(ops[1].reg)
            if src in regs:
                val=regs[src]+ops[2].imm; regs[ins.reg_name(ops[0].reg)]=val
                s=cstr_at(val)
                if s is not None: ann.append(f"-> str@{val:#x} {s!r}")
                else:
                    fn,_=func_at(val)
                    if fn: ann.append(f"-> {fn}")
                    else: ann.append(f"-> addr@{val:#x}")
        elif ins.id==ARM64_INS_BL and ops and ops[0].type==ARM64_OP_IMM:
            t=ops[0].imm
            if t in plt_map: ann.append(f"-> PLT {plt_map[t]}")
            else:
                fn,doff=func_at(t)
                ann.append(f"-> {fn}+{doff}" if fn else f"-> sub_{t:x}")
        elif ins.id==ARM64_INS_LDR and len(ops)>=2 and ops[1].type==ARM64_OP_MEM and ops[1].mem.base!=0 and ins.reg_name(ops[1].mem.base)=='pc':
            # literal pool: disp is absolute pc-relative in capstone for pc base? compute via ins.address+disp
            tgt=ins.address+ops[1].mem.disp
            o=va_to_off(tgt)
            if o is not None and tgt+8<=len(data):
                v=u64(o)
                s=cstr_at(v)
                ann.append(f"[lit @{v:#x}"+(f" {s!r}" if s else "")+"]")
        lines.append(f"0x{ins.address:06x}: {ins.mnemonic:8s} {ins.op_str:42s} {'; '.join(ann)}")
    return lines

# targets: helpers called from seal/open/AesDecrypt + anti-tamper + merge helpers
HELPERS = [0x6afd0,0x6aed0,0x6b164,0x6c3a8,0x6c578,0x6c58c,0x69b4c,0x694f4,0x692c8,0x68d34,0x69f84,0x69fb4,
           0x67914,0x67a0c,0x69228,0x66128,0x66098,0x65c3c,0x63500]
seen=set()
for h in HELPERS:
    r=fde_at(h)
    if not r: print("no FDE",hex(h)); continue
    a,b=r
    if a in seen: continue
    seen.add(a)
    name,_=func_at(a)
    label=name or f"sub_{a:x}"
    lines=disasm_range(a,b-a,label)
    fn=os.path.join(OUT,f"sub_{a:x}.asm.txt")
    open(fn,'w').write("\n".join(lines)+"\n")
    print(f"{label} @0x{a:x} size={b-a} -> sub_{a:x}.asm.txt ({len(lines)} lines)")
