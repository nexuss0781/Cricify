import struct, os, json

def uleb128(data, off):
    result = 0; shift = 0
    while True:
        b = data[off]; off += 1
        result |= (b & 0x7f) << shift
        if b < 0x80: return result, off
        shift += 7

def mutf8(data):
    out=[]; i=0; n=len(data)
    while i < n:
        b=data[i]; i+=1
        if b < 0x80:
            out.append(chr(b))
        elif (b & 0xE0) == 0xC0:
            if i>=n: break
            b2=data[i]; i+=1
            out.append(chr(((b & 0x1F) << 6) | (b2 & 0x3F)))
        elif (b & 0xF0) == 0xE0:
            if i+1>=n: break
            b2=data[i]; b3=data[i+1]; i+=2
            cp = ((b & 0x0F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F)
            if 0 <= cp <= 0x10FFFF: out.append(chr(cp))
        else:
            if i+2>=n: break
            b2=data[i]; b3=data[i+1]; b4=data[i+2]; i+=3
            cp = ((b & 0x07) << 18) | ((b2 & 0x3F) << 12) | ((b3 & 0x3F) << 6) | (b4 & 0x3F)
            if 0x10000 <= cp <= 0x10FFFF:
                out.append(chr(cp))
            else:
                out.append('?')
    return ''.join(out)

def dex_strings(data):
    string_ids_size, = struct.unpack_from('<I', data, 56)
    string_ids_off, = struct.unpack_from('<I', data, 60)
    res=[]
    for i in range(string_ids_size):
        str_off, = struct.unpack_from('<I', data, string_ids_off + i*4)
        utf16_size, p = uleb128(data, str_off)
        end = data.find(b'\x00', p)
        if end == -1: end = p
        res.append(mutf8(data[p:end]))
    return res

def dex_types(data, strings):
    type_ids_size, = struct.unpack_from('<I', data, 64)
    type_ids_off, = struct.unpack_from('<I', data, 68)
    res=[]
    for i in range(type_ids_size):
        idx, = struct.unpack_from('<I', data, type_ids_off + i*4)
        res.append(strings[idx] if idx < len(strings) else '')
    return res

def dex_protos(data, strings, types):
    proto_ids_size, = struct.unpack_from('<I', data, 72)
    proto_ids_off, = struct.unpack_from('<I', data, 76)
    res=[]
    for i in range(proto_ids_size):
        shorty_idx, return_type_idx, parameters_off = struct.unpack_from('<III', data, proto_ids_off + i*12)
        params=[]
        if parameters_off:
            size, = struct.unpack_from('<I', data, parameters_off)
            for j in range(size):
                t_idx, = struct.unpack_from('<H', data, parameters_off+4+j*2)
                params.append(types[t_idx])
        res.append((strings[shorty_idx], types[return_type_idx], params))
    return res

def dex_methods(data, strings, types, protos):
    method_ids_size, = struct.unpack_from('<I', data, 88)
    method_ids_off, = struct.unpack_from('<I', data, 92)
    res=[]
    for i in range(method_ids_size):
        class_idx, proto_idx, name_idx = struct.unpack_from('<HHI', data, method_ids_off + i*8)
        res.append((types[class_idx], protos[proto_idx], strings[name_idx]))
    return res

def dex_fields(data, strings, types):
    field_ids_size, = struct.unpack_from('<I', data, 80)
    field_ids_off, = struct.unpack_from('<I', data, 84)
    res=[]
    for i in range(field_ids_size):
        class_idx, type_idx, name_idx = struct.unpack_from('<HHI', data, field_ids_off + i*8)
        res.append((types[class_idx], types[type_idx], strings[name_idx]))
    return res

def instr_width(op, units, idx):
    if op == 0x00:
        if idx < len(units):
            u = units[idx]
            if u == 0x0100 and idx+3 < len(units):
                size = units[idx+3]; return 4 + size*2
            if u == 0x0200 and idx+1 < len(units):
                size = units[idx+1]; return 2 + size*4
            if u == 0x0300 and idx+3 < len(units):
                elem_width = units[idx+1]; size = units[idx+2] | (units[idx+3] << 16)
                return 4 + ((elem_width*size + 1)//2)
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

def strings_in_code(data, code_off):
    if code_off == 0: return []
    registers_size, ins_size, outs_size, tries_size, debug_info_off, insns_size = struct.unpack_from('<HHHHII', data, code_off)
    insns_off = code_off + 16
    units = list(struct.unpack_from('<'+'H'*insns_size, data, insns_off))
    out=[]; idx=0
    while idx < len(units):
        u = units[idx]; op = u & 0xff
        if op == 0x1a:
            if idx+1 < len(units): out.append(units[idx+1])
            idx += 2; continue
        if op == 0x1b:
            if idx+2 < len(units): out.append(units[idx+1] | (units[idx+2] << 16))
            idx += 3; continue
        idx += instr_width(op, units, idx)
    return out

class Dex:
    def __init__(self, path):
        with open(path,'rb') as f: self.data=f.read()
        self.strings=dex_strings(self.data)
        self.types=dex_types(self.data, self.strings)
        self.protos=dex_protos(self.data, self.strings, self.types)
        self.methods=dex_methods(self.data, self.strings, self.types, self.protos)
        self.fields=dex_fields(self.data, self.strings, self.types)
        self.class_defs_size, = struct.unpack_from('<I', self.data, 96)
        self.class_defs_off, = struct.unpack_from('<I', self.data, 100)

    def get_class_def(self, type_name):
        for i in range(self.class_defs_size):
            off=self.class_defs_off + i*32
            class_idx, = struct.unpack_from('<I', self.data, off)
            if self.types[class_idx] == type_name:
                return off
        return None

    def decode_class(self, class_def_off):
        d=self.data
        (class_idx, access_flags, superclass_idx, interfaces_off, source_file_idx,
         annotations_off, class_data_off, static_values_off) = struct.unpack_from('<IIIIIIII', d, class_def_off)
        result = {
            'name': self.types[class_idx],
            'access': access_flags,
            'super': self.types[superclass_idx] if superclass_idx!=0xFFFFFFFF else None,
            'source': self.strings[source_file_idx] if source_file_idx!=0xFFFFFFFF else None,
            'static_fields': [], 'instance_fields': [], 'direct_methods': [], 'virtual_methods': []
        }
        if class_data_off == 0:
            return result
        p = class_data_off
        static_fields_size,p = uleb128(d,p)
        instance_fields_size,p = uleb128(d,p)
        direct_methods_size,p = uleb128(d,p)
        virtual_methods_size,p = uleb128(d,p)
        field_idx=0
        for _ in range(static_fields_size):
            diff,p = uleb128(d,p); access,p = uleb128(d,p); field_idx+=diff
            cls,typ,name = self.fields[field_idx]
            result['static_fields'].append((access, typ, name))
        field_idx=0
        for _ in range(instance_fields_size):
            diff,p = uleb128(d,p); access,p = uleb128(d,p); field_idx+=diff
            cls,typ,name = self.fields[field_idx]
            result['instance_fields'].append((access, typ, name))
        method_idx=0
        for _ in range(direct_methods_size):
            diff,p = uleb128(d,p); access,p = uleb128(d,p); code_off,p = uleb128(d,p); method_idx+=diff
            cls,proto,name = self.methods[method_idx]
            result['direct_methods'].append((access, proto, name, code_off))
        method_idx=0
        for _ in range(virtual_methods_size):
            diff,p = uleb128(d,p); access,p = uleb128(d,p); code_off,p = uleb128(d,p); method_idx+=diff
            cls,proto,name = self.methods[method_idx]
            result['virtual_methods'].append((access, proto, name, code_off))
        return result

base='work/apk_unzipped'
outdir='Cricify/re_artifacts'
os.makedirs(outdir+'/dex', exist_ok=True)
os.makedirs(outdir+'/notes', exist_ok=True)

dex=Dex(base+'/classes.dex')

# context around key strings
targets = ['https://newembedplay.xyz','/api/playlist-token?slug=','/api/playlist-token','/config.json','updateWeb','updateLink','tokenApi','cricfy-playlist-v1','PlaylistCipher','https://dokoplay.xyz','server_lookup.php','rtstv.xyz','slug=']
idxs = []
for i,s in enumerate(dex.strings):
    sl=s.lower()
    for t in targets:
        if t.lower() in sl:
            idxs.append((i,t,s))
            break
printed=set()
with open(outdir+'/dex/key_string_context.txt','w') as f:
    for i,t,s in idxs:
        for j in range(max(0,i-20), min(len(dex.strings), i+20)):
            if j in printed: continue
            printed.add(j)
            marker = '>>>' if j==i else '   '
            v = dex.strings[j]
            if len(v) > 400: v=v[:400]+'...'
            f.write(f"{marker} {j}: {v}\n")
        f.write('---\n')

# class dump
targets = [
 'Lcom/android/vending/networking/PlaylistCipher;',
 'Lcom/android/vending/networking/Baker;',
 'Lcom/android/vending/player/PlayerActivity;',
 'Lcom/android/vending/activities/WebActivity;',
 'Lcom/android/vending/activities/Splash;',
 'Lcom/android/vending/activities/MainActivity;',
 'Lcom/android/vending/fragments/HomeFragment;',
 'Lcom/android/vending/fragments/PlaylistsFragment;',
 'Lcom/android/vending/fragments/PlaylistFragment;',
 'Lcom/android/vending/helpers/PushService;',
 'Lcom/android/vending/App;',
]
with open(outdir+'/dex/class_dump.txt','w') as f:
    for t in targets:
        off = dex.get_class_def(t)
        if off is None:
            f.write('NOT FOUND '+t+'\n')
            continue
        info = dex.decode_class(off)
        f.write(f"=== CLASS {info['name']} extends {info['super']} src {info['source']}\n")
        for a,typ,name in info['static_fields']:
            f.write(f"  SF {hex(a)} {typ} {name}\n")
        for a,typ,name in info['instance_fields']:
            f.write(f"  IF {hex(a)} {typ} {name}\n")
        for a,proto,name,code_off in info['direct_methods']+info['virtual_methods']:
            shorty,ret,params = proto
            f.write(f"  M {hex(a)} {name} {shorty} {ret} {params} code={code_off}\n")
            if code_off:
                sidxs = strings_in_code(dex.data, code_off)
                for si in sidxs:
                    if si < len(dex.strings):
                        s = dex.strings[si]
                        sl=s.lower()
                        if any(k in sl for k in ['http','https','api','token','slug','m3u8','mpd','playlist','seal','cipher','key','hmac','aes','base64','json','config','update','match','live','stream','embed','newembed','dokoplay','cric','origin','referer','user-agent','cookie','iv','secret','decrypt','encrypt','sign','/','.xyz','.php','isstream']):
                            ss=s if len(s)<=300 else s[:300]+'...'
                            f.write(f"     S: {ss!r}\n")
        f.write('\n')

# xref for key needles
needle_idxs = set()
needles = ['newembedplay','dokoplay','playlist-token','/config.json','server_lookup','rtstv.xyz','cricfy-playlist-v1','/api/playlist-token?slug=']
for i,s in enumerate(dex.strings):
    sl=s.lower()
    if any(n in sl for n in needles):
        needle_idxs.add(i)
with open(outdir+'/dex/string_xrefs.txt','w') as f:
    f.write('needle string idxs:\n')
    for i in sorted(needle_idxs):
        f.write(f"{i} {dex.strings[i]!r}\n")
    # scan methods
    data=dex.data
    for ci in range(dex.class_defs_size):
        off=dex.class_defs_off + ci*32
        (class_idx, access_flags, superclass_idx, interfaces_off, source_file_idx,
         annotations_off, class_data_off, static_values_off) = struct.unpack_from('<IIIIIIII', data, off)
        if class_data_off == 0: continue
        p=class_data_off
        sf_size,p=uleb128(data,p); if_size,p=uleb128(data,p); dm_size,p=uleb128(data,p); vm_size,p=uleb128(data,p)
        field_idx=0
        for _ in range(sf_size):
            diff,p=uleb128(data,p); acc,p=uleb128(data,p); field_idx+=diff
        field_idx=0
        for _ in range(if_size):
            diff,p=uleb128(data,p); acc,p=uleb128(data,p); field_idx+=diff
        method_idx=0
        for _ in range(dm_size):
            diff,p=uleb128(data,p); acc,p=uleb128(data,p); code_off,p=uleb128(data,p); method_idx+=diff
            for si in strings_in_code(data, code_off):
                if si in needle_idxs:
                    cls,proto,name = dex.methods[method_idx]
                    f.write(f"HIT direct {cls} {name} -> {dex.strings[si]!r}\n")
        method_idx=0
        for _ in range(vm_size):
            diff,p=uleb128(data,p); acc,p=uleb128(data,p); code_off,p=uleb128(data,p); method_idx+=diff
            for si in strings_in_code(data, code_off):
                if si in needle_idxs:
                    cls,proto,name = dex.methods[method_idx]
                    f.write(f"HIT virtual {cls} {name} -> {dex.strings[si]!r}\n")

# dump all interesting url/api strings
interesting=[]
keys=['http://','https://','/api/','playlist-token','config.json','m3u8','mpd','tokenapi','slug','newembed','dokoplay','rtstv','cricbuzz','hotstar','server_lookup','updateweb','updatelink']
seen=set()
for s in dex.strings:
    sl=s.lower()
    if any(k in sl for k in keys):
        if s not in seen:
            seen.add(s); interesting.append(s)
with open(outdir+'/dex/interesting_strings.txt','w') as f:
    for s in interesting:
        f.write(s.replace('\n','\\n')+'\n')

# also dump classes in com.android.vending and com.cricfytv
app_classes=[]
for i in range(dex.class_defs_size):
    off=dex.class_defs_off + i*32
    class_idx, = struct.unpack_from('<I', dex.data, off)
    name = dex.types[class_idx]
    if name.startswith('Lcom/android/vending/') or name.startswith('Lcom/cricfytv/'):
        app_classes.append(name)
with open(outdir+'/dex/app_classes.txt','w') as f:
    for n in sorted(app_classes):
        f.write(n+'\n')

print('ok')
