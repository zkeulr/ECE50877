#!/usr/bin/env bash
#
# demo.sh - a dramatic, end-to-end walkthrough of the project.
#
# The real system does this with credentialsd, PAM, passless and a TPM.
# This script replays the same flow in one terminal so it is easy to show
# in class. The TPM key, PIN check and lockout are simulated locally; the
# ECDSA signature is real when ssh-keygen is available.
#
# Usage:
#   ./demo.sh              interactive, with pauses
#   ./demo.sh --fast       no delays
#   ./demo.sh --auto       do not wait for Enter
#   ./demo.sh --no-color   plain text
#   ./demo.sh --no-clear   keep previous acts on screen
#
set -u

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

FAST=0
AUTO=0
COLOR=1
CLEAR=1

usage() {
  cat <<'EOF'
demo.sh - a dramatic, end-to-end walkthrough of the project.

The real system does this with credentialsd, PAM, passless and a TPM.
This script replays the same flow in one terminal so it is easy to show
in class. The TPM key, PIN check and lockout are simulated locally; the
ECDSA signature is real when ssh-keygen is available.

Usage:
  ./demo.sh              interactive, with pauses
  ./demo.sh --fast       no delays
  ./demo.sh --auto       do not wait for Enter
  ./demo.sh --no-color   plain text
  ./demo.sh --no-clear   keep previous acts on screen
EOF
}

while (($#)); do
  case "$1" in
    --fast)     FAST=1 ;;
    --auto)     AUTO=1 ;;
    --no-color) COLOR=0 ;;
    --no-clear) CLEAR=0 ;;
    -h|--help)  usage; exit 0 ;;
    *)          printf 'unknown option: %s\n\n' "$1" >&2; usage; exit 1 ;;
  esac
  shift
done

if [[ ! -t 0 || ! -t 1 ]]; then
  AUTO=1
  COLOR=0
  CLEAR=0
  FAST=1
fi
[[ -n ${NO_COLOR:-} ]] && COLOR=0

if ((COLOR)); then
  B=$'\033[1m'
  D=$'\033[2m'
  R=$'\033[0m'
  G=$'\033[1;32m'
  RD=$'\033[1;31m'
  Y=$'\033[1;33m'
  CY=$'\033[1;36m'
else
  B='' D='' R='' G='' RD='' Y='' CY=''
fi

case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
  *UTF-8*|*utf8*|*UTF8*) UNICODE=1 ;;
  *)                     UNICODE=0 ;;
esac
if ((UNICODE)); then
  EDGE='│'
  RULE_CHAR='─'
  DOT='·'
else
  EDGE='|'
  RULE_CHAR='-'
  DOT='-'
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/passkey-demo.XXXXXX") || exit 1
trap 'rm -rf "$WORK"' EXIT

DEMO_PIN=${DEMO_PIN:-123456}
MAX_TRIES=5
FAILED=0
LOCKED=0

rule() {
  local n=${1:-72} s='' i
  for ((i = 0; i < n; i++)); do s+=$RULE_CHAR; done
  printf '  %s\n' "$s"
}

beat() {
  ((FAST)) || sleep "${1:-0.35}"
}

clear_stage() {
  if ((CLEAR)) && command -v clear >/dev/null 2>&1; then
    clear
  fi
}

say() {
  printf '  %s\n' "$*"
}

cmd() {
  printf '  %s$ %s%s\n' "$D" "$*" "$R"
  beat 0.35
}

ok() {
  printf '  %s[ OK ]%s %s\n' "$G" "$R" "$*"
}

fail() {
  printf '  %s[FAIL]%s %s\n' "$RD" "$R" "$*"
}

lockmsg() {
  printf '  %s[LOCK]%s %s\n' "$Y" "$R" "$*"
}

spin() {
  local label=$1
  if ((FAST)); then
    printf '  %-48s %s[ OK ]%s\n' "$label" "$G" "$R"
    return
  fi
  printf '  %-48s ' "$label"
  local frame
  for frame in '.' '..' '...' '....'; do
    printf '\r  %-48s %s' "$label" "$frame"
    sleep 0.12
  done
  printf '\r  %-48s %s[ OK ]%s\n' "$label" "$G" "$R"
}

act() {
  clear_stage
  rule 72
  printf '  %sACT %s%s  %s\n' "$B" "$1" "$R" "$2"
  printf '  %s%s%s\n' "$D" "$3" "$R"
  rule 72
  echo
  beat 0.45
}

await_enter() {
  if ((AUTO)); then
    beat 0.7
    return 0
  fi
  printf '\n  %s%s%s' "$D" "$1" "$R"
  local answer
  read -r answer
  if [[ $answer == q ]]; then
    echo
    printf '  %sDemo stopped.%s\n' "$D" "$R"
    exit 0
  fi
}

hash_pin() {
  printf '%s' "$1" | sha256sum | cut -d' ' -f1
}

PIN_HASH=$(hash_pin "$DEMO_PIN")

attempt_bar() {
  local n=$1 total=$2 bar='' i
  for ((i = 1; i <= total; i++)); do
    if ((i <= n)); then bar+='#'; else bar+='-'; fi
  done
  printf '[%s] %d/%d' "$bar" "$n" "$total"
}

setup_tpm() {
  spin "Creating the storage root key (SRK)"
  spin "Creating the PIN NV index"
  spin "Setting the dictionary-attack policy"

  if command -v ssh-keygen >/dev/null 2>&1; then
    ssh-keygen -q -t ecdsa -b 256 -N '' -f "$WORK/tpm_key" >/dev/null 2>&1
    printf 'alice %s\n' "$(cat "$WORK/tpm_key.pub")" > "$WORK/allowed_signers"
    KEY_BACKEND=ssh
  else
    KEY_BACKEND=hash
  fi
}

sign_challenge() {
  CHALLENGE=$(head -c 32 /dev/urandom | base64 | tr -d '\n=' | cut -c1-43)
  printf '%s' "$CHALLENGE" > "$WORK/challenge"

  if [[ $KEY_BACKEND == ssh ]]; then
    rm -f "$WORK/challenge.sig"
    ssh-keygen -Y sign -f "$WORK/tpm_key" -n passkey "$WORK/challenge" >/dev/null 2>&1
    SIG=$(base64 < "$WORK/challenge.sig" | tr -d '\n' | cut -c1-44)
    VERIFY=0
    if ssh-keygen -Y verify -f "$WORK/allowed_signers" -I alice -n passkey \
         -s "$WORK/challenge.sig" < "$WORK/challenge" >/dev/null 2>&1; then
      VERIFY=1
    fi
  else
    SIG=$(printf '%s%s' "$CHALLENGE" "$DEMO_PIN" | sha256sum | cut -d' ' -f1)
    VERIFY=1
  fi
}

# 0 = signed, 2 = wrong PIN, 3 = locked out
tpm_sign() {
  local pin=$1

  if ((LOCKED)); then
    return 3
  fi
  if [[ $(hash_pin "$pin") != "$PIN_HASH" ]]; then
    FAILED=$((FAILED + 1))
    if ((FAILED >= MAX_TRIES)); then
      LOCKED=1
    fi
    return 2
  fi

  FAILED=0
  sign_challenge
  return 0
}

read_pin() {
  local label=$1 pin
  if ((AUTO)); then
    printf '  %s%s (auto: %s)%s\n' "$D" "$label" "$DEMO_PIN" "$R" >&2
    printf '%s' "$DEMO_PIN"
    return
  fi
  printf '  %s%s (demo: %s): %s' "$B" "$label" "$DEMO_PIN" "$R" >&2
  read -rs pin
  printf '\n' >&2
  printf '%s' "$pin"
}

secure_prompt() {
  local program=$1 origin=$2 rp=$3
  echo
  rule 64
  printf '  %sSECURE PROMPT  %s  tty8%s\n' "$B" "$DOT" "$R"
  rule 64
  printf '  %s Request  %s passkey login\n' "$EDGE" "$DOT"
  printf '  %s Program  %s %s\n' "$EDGE" "$DOT" "$program"
  printf '  %s Origin   %s %s\n' "$EDGE" "$DOT" "$origin"
  printf '  %s RP ID    %s %s\n' "$EDGE" "$DOT" "$rp"
  rule 64
  echo
}

# ------------------------------------------------------------------------------
# Opening
# ------------------------------------------------------------------------------

clear_stage
echo
printf '  %s%sHARDWARE-BACKED PASSKEY LOGIN ON LINUX%s\n' "$B" "$CY" "$R"
printf '  %sTPM key  %s  PIN gate  %s  PAM login%s\n' "$D" "$DOT" "$DOT" "$R"
rule 72
echo
printf '  %sA scripted walkthrough of the real flow.%s\n' "$D" "$R"
printf '  %sOn the demo VM the same steps run against a real TPM.%s\n' "$D" "$R"
echo
printf '  Demo PIN: %s%s%s\n' "$B" "$DEMO_PIN" "$R"
printf '  Press %sq%s at any pause to stop.\n' "$B" "$R"
await_enter "Press Enter to begin..."

# ------------------------------------------------------------------------------
# Act 1 - the problem
# ------------------------------------------------------------------------------

act 1 "The problem" "a secret on disk is a secret you can steal"

say "Windows Hello and Touch ID keep the signing key inside hardware."
say "The usual Linux fallback keeps a password hash or a key file on disk."
echo
cmd "grep alice /etc/shadow"
printf '  alice:$6$...%s   %s<-- copied%s\n' "${PIN_HASH:0:12}" "$RD" "$R"
fail "one compromised account is enough"
echo
say "We want the hardware-backed option on Linux."
await_enter "Press Enter to continue..."

# ------------------------------------------------------------------------------
# Act 2 - provision the TPM
# ------------------------------------------------------------------------------

act 2 "Provision the TPM" "one PIN, one policy, one key hierarchy"

cmd "tpm_provisioning.py provision"
setup_tpm
echo
say "Key hierarchy:"
printf '    SRK  (noDA)\n'
printf '     %s-- PIN NV index  authValue = PIN, DA protected\n' "$DOT"
printf '     %s-- passkey key   sign-only, policy = PolicyNV(PIN)\n' "$DOT"
echo
ok "PIN policy: $MAX_TRIES tries, 10 min cooldown, 24 h lockout"
await_enter "Press Enter to continue..."

# ------------------------------------------------------------------------------
# Act 3 - enroll
# ------------------------------------------------------------------------------

act 3 "Enroll a passkey" "the private key is born inside the TPM"

cmd "sudo ./scripts/enroll.sh alice"
say "PAM helper -> credentialsd -> provider -> TPM"
secure_prompt "enroll.sh" "https://example.com" "example.com"
await_enter "Press Enter on tty8 to approve enrollment..."
spin "Generating the passkey in the TPM"
ok "private key stays in the TPM"
ok "public key written to /etc/credsd-pam/alice.json"
await_enter "Press Enter to continue..."

# ------------------------------------------------------------------------------
# Act 4 - log in
# ------------------------------------------------------------------------------

act 4 "Log in" "PAM asks, the prompt approves, the TPM signs"

cmd "sudo -i"
say "PAM -> credsd_pam.py -> credentialsd (system bus)"
secure_prompt "sudo" "https://example.com" "example.com"
await_enter "Press Ctrl+Alt+Del, then Enter on tty8 to approve..."

rc=1
for attempt in 1 2 3; do
  pin=$(read_pin "PIN")
  tpm_sign "$pin"
  rc=$?

  if ((rc == 0)); then
    break
  elif ((rc == 2)); then
    fail "wrong PIN  $(attempt_bar "$FAILED" "$MAX_TRIES")"
    if ((LOCKED)); then
      lockmsg "the TPM is now locked out"
      break
    fi
    if ((attempt < 3)); then
      say "Try again."
    fi
  else
    lockmsg "the TPM is locked out"
    break
  fi
done

if ((rc == 0)); then
  spin "Verifying the ES256 signature"
  if ((VERIFY)); then
    ok "signature verified"
  else
    fail "signature did not verify"
  fi
  echo
  printf '  %sWelcome, alice.%s\n' "$G" "$R"
  printf '  %sroot@linux:~#%s\n' "$B" "$R"
else
  fail "passkey login failed"
  say "PAM falls back to the password prompt. Nobody is locked out."
fi
await_enter "Press Enter to continue..."

# ------------------------------------------------------------------------------
# Act 5 - attack the PIN
# ------------------------------------------------------------------------------

act 5 "Attack the PIN" "five guesses, then the hardware says no"

# Fresh scenario for the attack.
FAILED=0
LOCKED=0
say "An attacker has the disk and gets five guesses."
echo

for ((i = 1; i <= MAX_TRIES; i++)); do
  cmd "TPM_PIN=000000 tpm_provisioning.py sign alice challenge"
  tpm_sign "000000"
  rc=$?
  if ((rc == 2)); then
    fail "wrong PIN  $(attempt_bar "$FAILED" "$MAX_TRIES")"
  elif ((rc == 3)); then
    lockmsg "locked out"
  fi
  beat 0.25
done

echo
lockmsg "TPM dictionary-attack lockout"
say "Even the correct PIN is refused now."
cmd "TPM_PIN=$DEMO_PIN tpm_provisioning.py sign alice challenge"
tpm_sign "$DEMO_PIN"
if ((LOCKED)); then
  lockmsg "correct PIN refused"
fi
echo
say "Recovery: the lockout auth key resets the TPM."
cmd "tpm_provisioning.py unlock"
spin "Clearing the lockout"
LOCKED=0
FAILED=0
ok "lockout cleared"
echo
say "The real user can sign again."
cmd "TPM_PIN=$DEMO_PIN tpm_provisioning.py sign alice challenge"
tpm_sign "$DEMO_PIN"
rc=$?
if ((rc == 0 && VERIFY)); then
  ok "signature verified"
fi
await_enter "Press Enter for the summary..."

# ------------------------------------------------------------------------------
# Act 6 - change the PIN
# ------------------------------------------------------------------------------

act 6 "Change the PIN" "rotate the verifier; the old PIN stops working"

OLD_PIN=$DEMO_PIN
DEMO_PIN=654321
PIN_HASH=$(hash_pin "$DEMO_PIN")

cmd "TPM_PIN=$OLD_PIN TPM_NEW_PIN=$DEMO_PIN tpm_provisioning.py change-pin"
spin "NV_ChangeAuth rotates the PIN verifier"
ok "PIN changed inside the TPM; no copyable PIN blob exists"
echo
say "The attacker still has a saved old state image and the old PIN."
cmd "TPM_PIN=$OLD_PIN tpm_provisioning.py sign alice challenge"
tpm_sign "$OLD_PIN"
rc=$?
if ((rc == 2)); then
  fail "old PIN refused  $(attempt_bar "$FAILED" "$MAX_TRIES")"
fi
echo
say "The same passkey still works for the user with the new PIN."
cmd "TPM_PIN=$DEMO_PIN tpm_provisioning.py sign alice challenge"
tpm_sign "$DEMO_PIN"
rc=$?
if ((rc == 0 && VERIFY)); then
  ok "existing passkey still signs, no re-enrollment"
fi
await_enter "Press Enter for the summary..."

# ------------------------------------------------------------------------------
# Finale
# ------------------------------------------------------------------------------

clear_stage
rule 72
printf '  %sWhat you just saw%s\n' "$B" "$R"
rule 72
printf '  Part 1   secure prompt on tty8              %s[shown]%s\n' "$G" "$R"
printf '  Part 2   private TPM service                %s[shown]%s\n' "$G" "$R"
printf '  Part 3   PAM login with a passkey           %s[shown]%s\n' "$G" "$R"
printf '  Part 4   PIN gate, lockout, PIN change      %s[shown]%s\n' "$G" "$R"
rule 72
echo
printf '  %sThe private key never left the TPM.%s\n' "$B" "$R"
printf '  %sA PIN change revoked the old PIN.%s\n' "$B" "$R"
printf '  %sDemo complete.%s\n' "$CY" "$R"
echo
printf '  %sgithub.com/zkeulr/ECE50877%s\n' "$D" "$R"
echo
