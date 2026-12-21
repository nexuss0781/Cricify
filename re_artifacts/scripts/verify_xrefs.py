#!/usr/bin/env python3
"""Authoritative invoke-xref verification using androguard's own instruction
decoder (avoids hand-rolled width-table desync). Finds all callers of target
methods and all methods referencing target const-strings / const-classes."""
import os, json, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from androguard.core.dex import DEX

TARGET_METHODS = {
 ("Lcom/android/vending/networking/PlaylistCipher;","seal"),
 ("Lcom/android/vending/networking/PlaylistCipher;","open"),
 ("Lcom/android/vending/networking/PlaylistCipher;","utcAccessToken"),
 ("Lcom/android/vending/networking/Baker;","merge"),
 ("Lx44;","k"),("Lx44;","a"),("Lx44;","c"),("Lx44;","e"),("Lx44;","d"),
 ("Lcom/android/vending/player/CricfyPlayerView;","u"),
 ("Lcom/android/vending/activities/MainActivity;","d0"),
 ("Lb80;","c"),("Lb80;","g"),("Lb80;","a"),
 ("Lw14;","h"),("Lt14;","invokeSuspend"),
}
TARGET_STRINGS = ["/api/playlist-token","newembedplay","dokoplay","rtstv.xyz","CFP1.",
                  "server_lookup","/mono.m3u8","x-test","r2_config_urls","cric_api1","cric_api2"]
TARGET_TYPES = {"Lcom/android/vending/player/PlayerActivity;","Lcom/android/vending/activities/WebActivity;"}

out = {"callers": {}, "string_refs": {}, "type_refs": {}}
for dexname in ["classes.dex","classes2.dex"]:
    path = os.path.join(ROOT, "re_artifacts/decoded", dexname)
    vm = DEX(open(path,'rb').read())
    for c in vm.get_classes():
        cname = c.get_name()
        for m in c.get_methods():
            code = m.get_code()
            if code is None: continue
            mid = f"{dexname}:{cname}->{m.get_name()}{m.get_descriptor()}"
            for ins in code.get_bc().get_instructions():
                nm = ins.get_name()
                op = ins.get_output() if hasattr(ins,'get_output') else ''
                if nm.startswith("invoke"):
                    for (tc,tmn) in TARGET_METHODS:
                        if f"{tc}->{tmn}" in op or f"{tc}->{tmn}(" in op:
                            out["callers"].setdefault(f"{tc}->{tmn}", set()).add(mid)
                if nm in ("const-string","const-string/jumbo"):
                    for ts in TARGET_STRINGS:
                        if ts in op:
                            out["string_refs"].setdefault(ts, set()).add(mid)
                if nm == "const-class":
                    for tt in TARGET_TYPES:
                        if tt in op:
                            out["type_refs"].setdefault(tt, set()).add(mid)
serial = {k:{kk:sorted(vv) for kk,vv in v.items()} for k,v in out.items()}
for section in serial:
    print(f"### {section}")
    for k in sorted(serial[section]):
        print(f"{k} <-")
        for v in serial[section][k]: print(f"    {v}")
with open(os.path.join(ROOT,"re_artifacts/meta/verified_xrefs.json"),'w') as f:
    json.dump(serial,f,indent=1)
print("saved re_artifacts/meta/verified_xrefs.json")
