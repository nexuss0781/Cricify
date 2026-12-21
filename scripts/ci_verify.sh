#!/usr/bin/env bash
# Cricify RE — CI verification (structural + content checks on deliverables)
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
check_file() { [ -f "$1" ] || { echo "MISSING: $1"; fail=1; }; }
check_grep() { # file, fixed-string pattern, label
  if ! grep -qF "$2" "$1" 2>/dev/null; then echo "MISSING [$3]: '$2' in $1"; fail=1; fi
}
check_regex() {
  if ! grep -qE "$2" "$1" 2>/dev/null; then echo "MISSING [$3]: /$2/ in $1"; fail=1; fi
}

# --- required deliverables ---
for f in reports/FINAL_RE_REPORT.md reports/STREAMING_SOURCE_FINDINGS.md reports/CRYPTO_LAYERS.md \
         reports/SECURITY_RATING.md reports/EVIDENCE_INDEX.md reports/RUNTIME_CAPTURE_GUIDE.md \
         reports/VERIFICATION_CHECKLIST.md scripts/ci_verify.sh .github/workflows/re-verify.yml; do
  check_file "$f"
done

# --- FINAL_RE_REPORT headings ---
F=reports/FINAL_RE_REPORT.md
for h in "## Scope" "## Methodology" "## Match-to-Playback Flow" "## Streaming Sources" \
         "## Cryptographic Layers" "## Security Rating" "## Evidence"; do
  check_grep "$F" "$h" "FINAL heading"
done

# --- STREAMING core-question headings (verbatim) ---
S=reports/STREAMING_SOURCE_FINDINGS.md
check_grep "$S" "## After match is listed and opened, how are matches streamed?" "core Q1"
check_grep "$S" "## What website or live video source is used to stream?" "core Q2"
check_regex "$S" "CONFIRMED" "evidence labels"

# --- CRYPTO layers + required literal ---
C=reports/CRYPTO_LAYERS.md
check_grep "$C" "| Layer |" "layer table"
for kw in "CFP1." "cricfy-playlist-v1" "HmacSHA256" "AES/GCM/NoPadding" "AES-CBC" "isTampered"; do
  check_grep "$C" "$kw" "crypto keyword"
done

# --- SECURITY rating format + rubric ---
R=reports/SECURITY_RATING.md
check_regex "$R" "[0-9]+(\.[0-9]+)?/10" "x/10 rating"
check_grep "$R" "## Rubric" "rubric"

# --- EVIDENCE index lists key artifacts ---
E=reports/EVIDENCE_INDEX.md
for art in "re_artifacts/ghidra" "re_artifacts/jadx/snippets" "verified_xrefs" "apk_inventory.json" "domain_probe"; do
  check_grep "$E" "$art" "evidence artifact"
done

# --- checklist markers + runtime guide ---
check_grep reports/VERIFICATION_CHECKLIST.md "[x]" "checklist done markers"
check_grep reports/VERIFICATION_CHECKLIST.md "[ ]" "checklist pending markers"
check_grep reports/RUNTIME_CAPTURE_GUIDE.md "frida" "runtime guide frida"

# --- key evidence artifacts exist ---
for e in re_artifacts/meta/apk.sha256 re_artifacts/meta/apk_inventory.json \
         re_artifacts/meta/verified_xrefs.json re_artifacts/meta/native_symbols.txt \
         re_artifacts/ghidra/function_map.txt re_artifacts/jadx/snippets/x44.smali.txt \
         runtime_captures/frida/cricify_hooks.js runtime_captures/network/domain_probe_2026-12-21.md; do
  check_file "$e"
done

# --- scripts executable ---
[ -x scripts/ci_verify.sh ] || { echo "NOT EXECUTABLE: scripts/ci_verify.sh"; fail=1; }

# --- secret-leak grep (reports + captures; the pattern literals live in this script only) ---
if command -v rg >/dev/null 2>&1; then
  if rg -n "(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY)" reports runtime_captures 2>/dev/null; then
    echo "SECRET LEAK PATTERN FOUND"; fail=1
  fi
else
  if grep -rnE "(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY)" reports runtime_captures 2>/dev/null; then
    echo "SECRET LEAK PATTERN FOUND"; fail=1
  fi
fi

# --- workflow sanity ---
check_grep .github/workflows/re-verify.yml "ci_verify.sh" "workflow runs verifier"

if [ "$fail" -ne 0 ]; then echo "CI_VERIFY: FAIL"; exit 1; fi
echo "CI_VERIFY: PASS"
