#!/usr/bin/env python3
"""Render smali-style disassembly for selected methods via androguard.
Reads targets from re_artifacts/meta/disasm_targets.txt (class;method lines,
method may be '*' for all) plus defaults below. Writes per-class files to
re_artifacts/jadx/snippets/."""
import os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "re_artifacts/jadx/snippets")
os.makedirs(OUT, exist_ok=True)

from androguard.core.dex import DEX as DalvikVMDEX

DEXES = {"classes.dex": os.path.join(ROOT, "re_artifacts/decoded/classes.dex"),
         "classes2.dex": os.path.join(ROOT, "re_artifacts/decoded/classes2.dex")}

# (dex, class, method-or-*)
DEFAULT_TARGETS = [
 ("classes.dex","Lcom/android/vending/networking/PlaylistCipher;","*"),
 ("classes.dex","Lcom/android/vending/networking/Baker;","*"),
 ("classes.dex","Lx44;","*"), ("classes.dex","Lzh4;","*"), ("classes.dex","Lb8;","*"), ("classes.dex","Lgd2;","*"),
 ("classes.dex","Ll44;","*"), ("classes.dex","Lp44;","*"), ("classes.dex","Lw14;","*"), ("classes.dex","Lt14;","*"),
 ("classes.dex","Le81;","*"), ("classes.dex","Lzy;","*"), ("classes.dex","Lku;","*"), ("classes.dex","Lx14;","*"),
 ("classes.dex","Lya;","*"), ("classes.dex","Lud;","*"), ("classes.dex","Lzo2;","*"),
 ("classes.dex","Lcom/android/vending/player/CricfyPlayerView;","u"),
 ("classes.dex","Lcom/android/vending/player/PlayerActivity;","*"),
 ("classes.dex","Lcom/android/vending/activities/WebActivity;","*"),
 ("classes.dex","Lcom/android/vending/activities/MainActivity;","d0"),
 ("classes.dex","Lcom/android/vending/activities/MainActivity;","e0"),
 ("classes.dex","Lcom/android/vending/activities/MainActivity;","onCreate"),
 ("classes.dex","Lcom/android/vending/App;","onCreate"),
 ("classes.dex","Lcom/android/vending/activities/Splash;","onCreate"),
 ("classes.dex","Lcom/android/vending/helpers/PushService;","c"),
 ("classes.dex","Lcom/android/vending/fragments/HomeFragment;","*"),
 ("classes.dex","Lcom/android/vending/fragments/PlaylistFragment;","*"),
 ("classes.dex","Lcom/android/vending/fragments/PlaylistsFragment;","*"),
 ("classes.dex","Lcom/android/vending/fragments/ChannelsFragment;","*"),
 ("classes.dex","Lcom/android/vending/fragments/WebFragment;","*"),
 ("classes.dex","Ldz;","d"), ("classes.dex","Lli2;","invoke"), ("classes.dex","Ljg3;","invokeSuspend"),
 ("classes.dex","Lt22;","k"), ("classes.dex","Lbb1;","run"),
]

targets = list(DEFAULT_TARGETS)
tfile = os.path.join(ROOT, "re_artifacts/meta/disasm_targets.txt")
if os.path.exists(tfile):
    for line in open(tfile):
        line = line.strip()
        if not line or line.startswith("#"): continue
        parts = line.split("|")
        if len(parts) == 3: targets.append(tuple(parts))
        elif len(parts) == 2: targets.append(("classes.dex", parts[0], parts[1]))

by_dex = {}
for dexname, cls, meth in targets: by_dex.setdefault(dexname, []).append((cls, meth))

total = 0
for dexname, items in by_dex.items():
    path = DEXES.get(dexname)
    if not path: continue
    print("loading", dexname, flush=True)
    vm = DalvikVMDEX(open(path,'rb').read())
    classes = {c.get_name(): c for c in vm.get_classes()}
    per_class = {}
    for clsname, meth in items: per_class.setdefault(clsname, []).append(meth)
    for clsname, meths in per_class.items():
        c = classes.get(clsname)
        if c is None:
            print("  NOT FOUND", clsname); continue
        lines = [f"# class {clsname} extends {c.get_superclassname()}  (dex={dexname})"]
        for m in c.get_methods():
            if "*" not in meths and m.get_name() not in meths: continue
            code = m.get_code()
            if code is None:
                lines.append(f"\n.method {m.get_name()}{m.get_descriptor()}  [native/abstract, no code]")
                continue
            total += 1
            lines.append(f"\n.method {m.get_name()}{m.get_descriptor()}  access=0x{m.get_access_flags():x}")
            try:
                for ins in code.get_bc().get_instructions():
                    try: lines.append(f"    {ins.get_name():24s} {ins.get_output()}")
                    except Exception: lines.append(f"    {ins.get_name()}")
            except Exception as e:
                lines.append(f"    <disasm error: {e}>")
            lines.append(".end method")
        safe = clsname.strip('L;').replace('/','_')
        outpath = os.path.join(OUT, f"{safe}.smali.txt")
        with open(outpath,'w') as f: f.write("\n".join(lines)+"\n")
        print("  wrote", outpath, f"({len(lines)} lines)")
print("methods rendered:", total)
