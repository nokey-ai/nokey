#!/bin/sh
# Signs one darwin binary and, when notarization credentials are present,
# notarizes it. The release workflow runs this on each darwin build, before the archive
# is made, so a binary Apple rejects stops the release before anything is
# published.
#
# Usage: sign-darwin.sh <target triple> <binary path>
#
# Environment:
#   NOKEY_CODESIGN_IDENTITY  signing identity; unset or "-" signs ad-hoc
#   NOKEY_NOTARY_KEY_PATH    App Store Connect API key (.p8); unset skips
#   NOKEY_NOTARY_KEY_ID      its key ID
#   NOKEY_NOTARY_ISSUER_ID   the team's issuer ID
set -eu

target=$1
path=$2
identity=${NOKEY_CODESIGN_IDENTITY:--}
identifier=com.nokey-ai.nokey

if ! command -v codesign >/dev/null 2>&1; then
  echo "codesign not available, skipping $target"
  exit 0
fi

# The keychain trusts nokey by its designated requirement. An ad-hoc
# signature's requirement is the binary's hash, so it changes every build.
# A Developer ID signature's requirement is the identifier plus the Team ID
# under Apple's root, which survives new builds and certificate renewals.
if [ "$identity" = "-" ]; then
  codesign -f -s - --identifier "$identifier" "$path"
  echo "Signed $target ad-hoc"
  exit 0
fi

# The hardened runtime and a secure timestamp are what notarization requires.
# The timestamp also keeps the signature valid after the certificate expires.
codesign -f -s "$identity" --identifier "$identifier" --options runtime --timestamp "$path"
codesign --verify --strict --verbose=2 "$path"
echo "Signed $target with $identity"
codesign -d -r- "$path" 2>&1 | grep '^designated' || true

if [ -z "${NOKEY_NOTARY_KEY_PATH:-}" ]; then
  echo "::warning::no notarization credentials; $target is signed but not notarized"
  exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
ditto -c -k --keepParent "$path" "$work/nokey.zip"

# notarytool can exit 0 for a rejected submission, so read the status itself.
out=$(xcrun notarytool submit "$work/nokey.zip" \
  --key "$NOKEY_NOTARY_KEY_PATH" \
  --key-id "$NOKEY_NOTARY_KEY_ID" \
  --issuer "$NOKEY_NOTARY_ISSUER_ID" \
  --wait) || {
  echo "$out"
  exit 1
}
echo "$out"
if ! echo "$out" | grep -q 'status: Accepted'; then
  echo "::error::Apple did not accept the notarization of $target"
  exit 1
fi
echo "Notarized $target"
