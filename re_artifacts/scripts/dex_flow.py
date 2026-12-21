#!/usr/bin/env python3
"""Cricify targeted DEX flow analysis.

Parses classes.dex / classes2.dex directly (stdlib only for the graph),
builds reverse xrefs for crypto/streaming-relevant strings, types, fields
and method invocations, and renders smali-style disassembly (via androguard,
if available) for selected methods.

Outputs:
  re_artifacts/meta/dex_flow_xrefs.json   - graph / xrefs (machine readable)
  re_artifacts/meta/manifest_dump_summary.txt
  re_artifacts/jadx/snippets/<Class>.smali.txt  - selected method disassembly
  re_artifacts/jadx/snippets/embed_sniffer_js.txt - extracted JS blobs
"""
import struct, os, json, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEX_PATHS = [os.path.join(ROOT, "re_artifacts/decoded/classes.dex"),
             os.path.join(ROOT, "re_artifacts/decoded/classes2.dex")]
OUT_META = os.path.join(ROOT, "re_artifacts/meta")
OUT_SNIP = os.path.join(ROOT, "re_artifacts/jadx/snippets")
os.makedirs(OUT_META, exist_ok=True); os.makedirs(OUT_SNIP, exist_ok=True)

# ---------- low level helpers (adapted from re_artifacts/scripts/make_evidence.py) ----------
def uleb128(data, off):
    result = 0; shift = 0
    while True:
        b = data[off]; off += 1
        result |= (b & 0x7f) << shift
        if b < 0x80: return result, off
        shift += 7

def mutf8(data):
    out = []; i = 0; n = len(data)
    while i < n:
        b = data[i]; i += 1
        if b < 0x80: out.append(chr(b))
        elif (b & 0xE0) == 0xC0:
            if i >= n: break
            b2 = data[i]; i += 1
            out.append(chr(((b & 0x1F) << 6) | (b2 & 0x3F)))
        elif (b & 0xF0) == 0xE0:
            if i + 2 >= n: break
            b2 = data[i]; b3 = data[i+1]; i += 2
            cp = ((b & 0x0F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F)
            out.append(chr(cp) if 0 <= cp <= 0x10FFFF else '?')
        else:
            if i + 2 >= n: break
            i += 3
            out.append('?')
    return ''.join(out)

def instr_width(op, units, idx):
    if op == 0x00:
        if idx < len(units):
            u = units[idx]
            if u == 0x0100 and idx+3 < len(units): return 4 + units[idx+3]*2
            if u == 0x0200 and idx+1 < len(units): return 2 + units[idx+1]*4
            if u == 0x0300 and idx+3 < len(units):
                ew = units[idx+1]; size = units[idx+2] | (units[idx+3] << 16)
                return 4 + ((ew*size + 1)//2)
        return 1
    if op <= 0x0d: return 1
    if op <= 0x11: return 2
    if op == 0x12: return 1
    if op <= 0x16: return 2
    if op == 0x17: return 1
    if op == 0x18: return 5
    if op == 0x19: return 2
    if op == 0x1a: return 2
    if op == 0x1b: return 3
    if op == 0x1c: return 2
    if op == 0x1d: return 1
    if op == 0x1e: return 1
    if op == 0x1f: return 2
    if op == 0x20: return 2
    if op == 0x21: return 2
    if op == 0x22: return 2
    if op == 0x23: return 2
    if op == 0x24: return 3
    if op == 0x25: return 3
    if op == 0x26: return 3
    if op == 0x27: return 1
    if op == 0x28: return 1
    if op == 0x29: return 2
    if op == 0x2a: return 3
    if op == 0x2b: return 3
    if op == 0x2c: return 3
    if op <= 0x31: return 2
    if op <= 0x3d: return 2
    if op <= 0x43: return 1
    if op <= 0x51: return 2
    if op <= 0x5f: return 2
    if op <= 0x6d: return 2
    if op <= 0x72: return 3
    if op == 0x73: return 1
    if op <= 0x78: return 3
    if op <= 0x7a: return 1
    if op <= 0xe2: return 2
    return 2

class Dex:
    def __init__(self, path):
        self.path = path
        with open(path,'rb') as f: self.data = f.read()
        d = self.data
        def u32(off): return struct.unpack_from('<I', d, off)[0]
        def u16(off): return struct.unpack_from('<H', d, off)[0]
        self.strings = []
        ssz, soff = u32(56), u32(60)
        for i in range(ssz):
            so = u32(soff + i*4)
            _, p = uleb128(d, so)
            end = d.find(b'\x00', p)
            self.strings.append(mutf8(d[p:end if end!=-1 else p]))
        tsz, toff = u32(64), u32(68)
        self.types = [self.strings[u32(toff+i*4)] for i in range(tsz)]
        psz, poff = u32(72), u32(76)
        self.protos = []
        for i in range(psz):
            sh, rt, po = struct.unpack_from('<III', d, poff+i*12)
            params = []
            if po:
                size, = struct.unpack_from('<I', d, po)
                params = [self.types[struct.unpack_from('<H', d, po+4+j*2)[0]] for j in range(size)]
            self.protos.append((self.strings[sh], self.types[rt], params))
        fsz, foff = u32(80), u32(84)
        self.fields = []
        for i in range(fsz):
            ci, ti, ni = struct.unpack_from('<HHI', d, foff+i*8)
            self.fields.append((self.types[ci], self.types[ti], self.strings[ni]))
        msz, moff = u32(88), u32(92)
        self.methods = []
        for i in range(msz):
            ci, pi, ni = struct.unpack_from('<HHI', d, moff+i*8)
            self.methods.append((self.types[ci], self.protos[pi], self.strings[ni]))
        self.cd_size, self.cd_off = u32(96), u32(100)

    def iter_classes(self):
        d = self.data
        for i in range(self.cd_size):
            off = self.cd_off + i*32
            (class_idx, access, super_idx, ifaces_off, src_idx,
             annot_off, data_off, static_vals_off) = struct.unpack_from('<IIIIIIII', d, off)
            name = self.types[class_idx]
            sup = self.types[super_idx] if super_idx != 0xFFFFFFFF else None
            info = {'name': name, 'access': access, 'super': sup,
                    'source': self.strings[src_idx] if src_idx != 0xFFFFFFFF else None,
                    'static_fields': [], 'instance_fields': [], 'methods': []}
            if data_off == 0: continue
            p = data_off
            sf,p = uleb128(d,p); ifs,p = uleb128(d,p); dm,p = uleb128(d,p); vm,p = uleb128(d,p)
            fi = 0
            for _ in range(sf):
                diff,p = uleb128(d,p); acc,p = uleb128(d,p); fi += diff
                cls,typ,fn = self.fields[fi]
                info['static_fields'].append({'access': acc, 'type': typ, 'name': fn, 'field_idx': fi})
            fi = 0
            for _ in range(ifs):
                diff,p = uleb128(d,p); acc,p = uleb128(d,p); fi += diff
                cls,typ,fn = self.fields[fi]
                info['instance_fields'].append({'access': acc, 'type': typ, 'name': fn, 'field_idx': fi})
            for count, kind in ((dm,'direct'), (vm,'virtual')):
                mi = 0
                for _ in range(count):
                    diff,p = uleb128(d,p); acc,p = uleb128(d,p); code_off,p = uleb128(d,p); mi += diff
                    cls,proto,mname = self.methods[mi]
                    info['methods'].append({'kind': kind, 'access': acc, 'proto': proto,
                                            'name': mname, 'method_idx': mi, 'code_off': code_off,
                                            'class': cls})
            yield info

    def scan_code(self, code_off):
        """Return dict of referenced string/type/field/method indices for one method."""
        out = {'strings': set(), 'types': set(), 'fields': set(), 'methods': set()}
        if not code_off: return out
        d = self.data
        regs, ins, outs, tries, dbg, insns_size = struct.unpack_from('<HHHHII', d, code_off)
        units = list(struct.unpack_from('<'+'H'*insns_size, d, code_off+16))
        idx = 0
        while idx < len(units):
            op = units[idx] & 0xff
            w = instr_width(op, units, idx)
            try:
                if op == 0x1a and idx+1 < len(units) and units[idx+1] < len(self.strings): out['strings'].add(units[idx+1])
                elif op == 0x1b and idx+2 < len(units):
                    v = units[idx+1] | (units[idx+2] << 16)
                    if v < len(self.strings): out['strings'].add(v)
                elif op in (0x1c,0x1f,0x20,0x22) and idx+1 < len(units) and units[idx+1] < len(self.types): out['types'].add(units[idx+1])
                elif op in (0x24,0x25) and idx+2 < len(units) and units[idx+2] < len(self.types): out['types'].add(units[idx+2])
                elif 0x52 <= op <= 0x6d and idx+1 < len(units) and units[idx+1] < len(self.fields): out['fields'].add(units[idx+1])
                elif (0x6e <= op <= 0x72 or 0x74 <= op <= 0x78) and idx+1 < len(units) and units[idx+1] < len(self.methods): out['methods'].add(units[idx+1])
            except Exception:
                pass
            idx += w if w > 0 else 1
        return out

def proto_str(proto):
    shorty, ret, params = proto
    return f"{ret}({', '.join(params)})"

# ---------- needles ----------
NEEDLE_SUBSTR = ['newembedplay','dokoplay','rtstv.xyz','playlist-token','server_lookup',
                 '/premium','mono.m3u8','index.m3u8','tokenapi','cricfy-playlist',
                 'streamre','jwplayer','m3u8','/config.json','rtstv','hotstar','cricbuzz']
INTEREST_TYPES = {'Lcom/android/vending/player/PlayerActivity;','Lcom/android/vending/activities/WebActivity;',
                  'Lcom/android/vending/fragments/WebFragment;','Lcom/android/vending/networking/PlaylistCipher;',
                  'Lcom/android/vending/networking/Baker;'}
INTEREST_METHODS = {('Lcom/android/vending/networking/PlaylistCipher;','seal'),
                    ('Lcom/android/vending/networking/PlaylistCipher;','open'),
                    ('Lcom/android/vending/networking/PlaylistCipher;','utcAccessToken'),
                    ('Lcom/android/vending/networking/Baker;','merge')}
FOCUS_CLASSES = {
 'Lcom/android/vending/networking/PlaylistCipher;','Lcom/android/vending/networking/Baker;',
 'Lcom/android/vending/App;','Lcom/android/vending/activities/Splash;',
 'Lcom/android/vending/activities/MainActivity;','Lcom/android/vending/activities/WebActivity;',
 'Lcom/android/vending/player/PlayerActivity;','Lcom/android/vending/player/a;',
 'Lcom/android/vending/player/CricfyPlayerView;','Lcom/android/vending/player/FloatingPlayerActivity;',
 'Lcom/android/vending/player/FloatingPlayerService;',
 'Lcom/android/vending/fragments/HomeFragment;','Lcom/android/vending/fragments/PlaylistsFragment;',
 'Lcom/android/vending/fragments/PlaylistFragment;','Lcom/android/vending/fragments/ChannelsFragment;',
 'Lcom/android/vending/fragments/WebFragment;','Lcom/android/vending/fragments/FavouriteFragment;',
 'Lcom/android/vending/helpers/PushService;','Lx44;','Lzh4;','Lb8;','Lgd2;',
}
FIELD_WATCH = {'tokenapi','slug','urlstring','useragent','referrer','cookie','drmlicense','drmscheme',
               'isstream','updateweb','updatelink','secret','origin','headers','hdrs'}

results = {
  'method_string_refs': {},   # "Class;->name(proto)" -> [strings]
  'method_invokes_interest': {},  # method -> [invoked interest methods]
  'method_type_refs_interest': {},
  'method_field_refs_watch': {},
  'callers_of_interest': {},  # interest method -> [callers]
  'player_launch_sites': [],  # methods referencing PlayerActivity/WebActivity types
  'class_fields': {},        # focus/app classes -> fields
  'selected_methods': [],    # for disassembly
}
selected = set()  # (dexfile, class, name, proto_str)

for dex_path in DEX_PATHS:
    dex = Dex(dex_path)
    dexname = os.path.basename(dex_path)
    for cls in dex.iter_classes():
        cname = cls['name']
        is_app = cname.startswith('Lcom/android/vending/') or cname.startswith('Lcom/cricfytv/')
        focus = cname in FOCUS_CLASSES
        if is_app or focus:
            results['class_fields'][f"{dexname}:{cname}"] = {
                'super': cls['super'], 'source': cls['source'],
                'static_fields': cls['static_fields'], 'instance_fields': cls['instance_fields'],
                'methods': [{'kind': m['kind'], 'access': m['access'], 'name': m['name'],
                             'proto': proto_str(m['proto'])} for m in cls['methods']]}
        for m in cls['methods']:
            if not m['code_off']: continue
            mid = f"{cname}->{m['name']}({', '.join(m['proto'][2])}):{m['proto'][1]}"
            refs = dex.scan_code(m['code_off'])
            strs = [dex.strings[i] for i in sorted(refs['strings']) if i < len(dex.strings)]
            hit_strs = [s for s in strs if any(n in s.lower() for n in NEEDLE_SUBSTR)]
            types_hit = [dex.types[i] for i in sorted(refs['types']) if dex.types[i] in INTEREST_TYPES]
            meth_hits = []
            field_hits = []
            for mi in refs['methods']:
                if mi >= len(dex.methods): continue
                mc, mp, mn = dex.methods[mi]
                if (mc, mn) in INTEREST_METHODS:
                    meth_hits.append(f"{mc}->{mn}{proto_str(mp)}")
                    results['callers_of_interest'].setdefault(f"{mc}->{mn}", []).append(mid)
            for fi in refs['fields']:
                if fi >= len(dex.fields): continue
                fc, ft, fn = dex.fields[fi]
                if fn.lower() in FIELD_WATCH:
                    field_hits.append(f"{fc}.{fn}:{ft}")
            if hit_strs: results['method_string_refs'][mid] = hit_strs
            if meth_hits: results['method_invokes_interest'][mid] = meth_hits
            if types_hit:
                results['method_type_refs_interest'][mid] = types_hit
                results['player_launch_sites'].append({'method': mid, 'types': types_hit})
            if field_hits: results['method_field_refs_watch'][mid] = field_hits
            # selection for disassembly
            if cname in ('Lcom/android/vending/networking/PlaylistCipher;','Lcom/android/vending/networking/Baker;','Lx44;','Lzh4;','Lb8;','Lgd2;'):
                selected.add((dexname, cname, m['name'], proto_str(m['proto'])))
            elif hit_strs or meth_hits or types_hit:
                selected.add((dexname, cname, m['name'], proto_str(m['proto'])))
    # embed sniffer JS strings (full)
    js_hits = []
    for s in dex.strings:
        if 'streamRe' in s or 'jwplayer' in s or ('.m3u8' in s and 'function' in s):
            js_hits.append(s)
    if js_hits:
        with open(os.path.join(OUT_SNIP, f"embed_sniffer_js_{dexname}.txt"), 'w') as f:
            for i, s in enumerate(js_hits):
                f.write(f"--- JS blob {i} (len={len(s)}) in {dexname} ---\n{s}\n\n")

results['selected_methods'] = [f"{d}:{c}->{n}{p}" for (d,c,n,p) in sorted(selected)]
with open(os.path.join(OUT_META, "dex_flow_xrefs.json"), 'w') as f:
    json.dump(results, f, indent=1, default=str)
print("callers_of_interest:")
for k,v in results['callers_of_interest'].items(): print(" ", k, " <- ", v)
print("\nmethod_string_refs (key needles):")
for k,v in results['method_string_refs'].items():
    vv = [s if len(s)<=100 else s[:100]+'...<len=%d>'%len(s) for s in v]
    print(" ", k, "->", vv)
print("\nplayer/web launch-site type refs:")
for e in results['player_launch_sites']: print(" ", e)
print("\nfield watch hits:")
for k,v in results['method_field_refs_watch'].items(): print(" ", k, v)
print("\nselected methods:", len(selected))
for s in sorted(selected): print("  SEL", s)
