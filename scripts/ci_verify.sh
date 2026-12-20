#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() { echo "[FAIL] $*" >&2; exit 1; }
pass() { echo "[PASS] $*"; }

req_files=(
  "CRICIFY_TECHNICAL_RE_FINDINGS.md"
  "HARNESS/AGENT_HARNESS_PROMPT.md"
  "reports/FINAL_RE_REPORT.md"
  "reports/STREAMING_SOURCE_FINDINGS.md"
  "reports/CRYPTO_LAYERS.md"
  "reports/SECURITY_RATING.md"
  "reports/EVIDENCE_INDEX.md"
  "reports/VERIFICATION_CHECKLIST.md"
)

for f in "${req_files[@]}"; do
  [[ -f "$f" ]] || fail "Missing required file: $f"
  pass "Found $f"
done

grep -q "^## Scope" reports/FINAL_RE_REPORT.md || fail "FINAL_RE_REPORT.md missing '## Scope'"
grep -q "^## Methodology" reports/FINAL_RE_REPORT.md || fail "FINAL_RE_REPORT.md missing '## Methodology'"
grep -q "^## Match-to-Playback Flow" reports/FINAL_RE_REPORT.md || fail "FINAL_RE_REPORT.md missing '## Match-to-Playback Flow'"
grep -q "^## Streaming Sources" reports/FINAL_RE_REPORT.md || fail "FINAL_RE_REPORT.md missing '## Streaming Sources'"
grep -q "^## Cryptographic Layers" reports/FINAL_RE_REPORT.md || fail "FINAL_RE_REPORT.md missing '## Cryptographic Layers'"
grep -q "^## Security Rating" reports/FINAL_RE_REPORT.md || fail "FINAL_RE_REPORT.md missing '## Security Rating'"
grep -q "^## Evidence" reports/FINAL_RE_REPORT.md || fail "FINAL_RE_REPORT.md missing '## Evidence'"
pass "FINAL_RE_REPORT.md required headings present"

grep -q "^## After match is listed and opened, how are matches streamed?" reports/STREAMING_SOURCE_FINDINGS.md || fail "STREAMING_SOURCE_FINDINGS missing required question heading 1"
grep -q "^## What website or live video source is used to stream?" reports/STREAMING_SOURCE_FINDINGS.md || fail "STREAMING_SOURCE_FINDINGS missing required question heading 2"
pass "STREAMING_SOURCE_FINDINGS.md required questions present"

grep -q "| Layer |" reports/CRYPTO_LAYERS.md || fail "CRYPTO_LAYERS.md missing layer table"
pass "CRYPTO_LAYERS.md has layer table"

grep -Eq "[0-9]+(\.[0-9]+)?/10" reports/SECURITY_RATING.md || fail "SECURITY_RATING.md missing x/10 rating"
grep -q "## Rubric" reports/SECURITY_RATING.md || fail "SECURITY_RATING.md missing rubric"
pass "SECURITY_RATING.md has rating + rubric"

# Basic leak scan (best-effort)
if rg -n "(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY)" reports runtime_captures HARNESS 2>/dev/null; then
  fail "Potential secret/token detected in tracked report/harness/capture files"
fi
pass "Basic secret scan passed"

echo "All checks passed."
