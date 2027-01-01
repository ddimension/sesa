#!/usr/bin/env bash
# Code signing with the sesa certificate on macOS (ADR 0048), sourced by scripts/macos-package.sh.
#
#   sesa_sign_setup REQUIRE IDENTITY
#                                  IDENTITY: production or test. REQUIRE=1: fail without the signing
#                                  secret, 0: sign ad-hoc then
#   sesa_sign IDENTIFIER PATH      signs with the hardened runtime
#   sesa_sign_verify PATH          signature valid and (Mach-O, bundle) hardened runtime set
#   sesa_sign_requirement APP      the requirement a sesad must demand of the running GUI
#   sesa_sign_cleanup              removes the temporary keychain (call it from a trap)
#
# The secret comes from the environment: MACOS_SIGNING_P12 (base64 of the PKCS#12 file) and
# MACOS_SIGNING_P12_PASSWORD. Both are unset again after the import. Nothing of them is printed.
# The key in them must belong to the certificate pinned for IDENTITY (ADR 0048):
#   production   contrib/macos/sesa-codesign.pem        releases; sesad trusts it by default
#   test         contrib/macos/sesa-codesign-test.pem   CI test artifacts; a sesad trusts it only
#                                                       with `[approver] macos_gui_requirement`

# SHA-1 of the certificates. A self-signed certificate is not "valid" for the system, so codesign
# gets the identity by this hash; no trust setting is changed.
SESA_SIGN_CERT_PRODUCTION=CF4E5D26A794B0BB6A38B61679A9E2FB871C1AAF
SESA_SIGN_CERT_TEST=250C186522531922A49154AA0FEDA0669B64C4DF
# the requirements of crates/sesad/src/gui_signature.rs (tests there compare them)
SESA_SIGN_REQUIREMENT_PRODUCTION='identifier "org.sesa.gui" and certificate leaf = H"cf4e5d26a794b0bb6a38b61679a9e2fb871c1aaf"'
SESA_SIGN_REQUIREMENT_TEST='identifier "org.sesa.gui" and certificate leaf = H"250c186522531922a49154aa0feda0669b64c4df"'

sesa_sign_identity="-"
sesa_sign_dir=""
sesa_sign_keychain=""
sesa_sign_required=""

sesa_sign_setup() {
  local require="$1" identity="$2" password p12 k cert pem
  local search=()
  case "$identity" in
    production)
      cert="$SESA_SIGN_CERT_PRODUCTION"
      pem=contrib/macos/sesa-codesign.pem
      sesa_sign_required="$SESA_SIGN_REQUIREMENT_PRODUCTION"
      ;;
    test)
      cert="$SESA_SIGN_CERT_TEST"
      pem=contrib/macos/sesa-codesign-test.pem
      sesa_sign_required="$SESA_SIGN_REQUIREMENT_TEST"
      ;;
    *)
      echo "::error::unknown signing identity: $identity" >&2
      return 1
      ;;
  esac
  if [ -z "${MACOS_SIGNING_P12:-}" ] || [ -z "${MACOS_SIGNING_P12_PASSWORD:-}" ]; then
    if [ "$require" = 1 ]; then
      echo "::error::MACOS_SIGNING_P12 and MACOS_SIGNING_P12_PASSWORD are required" >&2
      return 1
    fi
    echo "No signing secret (forks): ad-hoc signatures; sesad does not trust this GUI as approver."
    return 0
  fi
  sesa_sign_dir="$(mktemp -d)"
  sesa_sign_keychain="$sesa_sign_dir/sesa-signing.keychain-db"
  p12="$sesa_sign_dir/sesa-signing.p12"
  password="$(openssl rand -hex 24)"
  echo "::add-mask::$password"
  (umask 077; printf '%s' "$MACOS_SIGNING_P12" | base64 --decode >"$p12")
  security create-keychain -p "$password" "$sesa_sign_keychain"
  security set-keychain-settings -lut 900 "$sesa_sign_keychain"
  security unlock-keychain -p "$password" "$sesa_sign_keychain"
  security import "$p12" -k "$sesa_sign_keychain" -f pkcs12 -P "$MACOS_SIGNING_P12_PASSWORD" -T /usr/bin/codesign >/dev/null
  rm -f "$p12"
  unset MACOS_SIGNING_P12 MACOS_SIGNING_P12_PASSWORD
  security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$sesa_sign_keychain" >/dev/null
  search=("$sesa_sign_keychain")
  while IFS= read -r k; do search+=("$k"); done < <(security list-keychains -d user | sed -e 's/^ *"//' -e 's/"$//')
  security list-keychains -d user -s "${search[@]}"
  if ! security find-identity -p codesigning "$sesa_sign_keychain" | grep -q "$cert"; then
    echo "::error::the signing secret does not hold the certificate $pem" >&2
    return 1
  fi
  sesa_sign_identity="$cert"
}

sesa_sign() {
  local keychain=()
  [ -z "$sesa_sign_keychain" ] || keychain=(--keychain "$sesa_sign_keychain")
  # ${a[@]+...}: the bash 3.2 of macOS treats an empty array as unset
  codesign --force --options runtime --timestamp=none ${keychain[@]+"${keychain[@]}"} \
    -s "$sesa_sign_identity" --identifier "$1" "$2"
}

sesa_sign_verify() {
  local info
  codesign --verify --strict --verbose=2 "$1"
  info="$(codesign -dvv "$1" 2>&1)"
  grep -E '^(Identifier|CodeDirectory|Authority)' <<<"$info" || true
  case "$1" in
    *.dmg) ;; # a disk image has no runtime flag
    *) grep -q 'flags=.*runtime' <<<"$info" || { echo "::error::$1: no hardened runtime" >&2; return 1; } ;;
  esac
}

sesa_sign_requirement() {
  # an ad-hoc signature has no certificate to require
  [ "$sesa_sign_identity" != "-" ] || return 0
  codesign --verify -R="$sesa_sign_required" "$1"
}

sesa_sign_cleanup() {
  [ -n "$sesa_sign_dir" ] || return 0
  security delete-keychain "$sesa_sign_keychain" 2>/dev/null || true
  rm -rf "$sesa_sign_dir"
}
