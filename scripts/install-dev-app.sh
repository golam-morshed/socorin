#!/usr/bin/env bash
# Installs Socorin Dev.app as the single, authoritative instance on this machine:
# 1. Quits any running instances.
# 2. Removes duplicate instances from ~/Applications or other directories.
# 3. Unregisters stale paths from macOS LaunchServices.
# 4. Hides build artifacts from Spotlight.
# 5. Copies the release bundle cleanly to /Applications/Socorin Dev.app.
# 6. Signs with entitlements and registers the single bundle with LaunchServices.
# 7. Launches /Applications/Socorin Dev.app.

set -euo pipefail
cd "$(dirname "$0")/.."

# 1. Quit running instances
pkill -f "/Applications/Socorin Dev.app/Contents/MacOS/socorin" 2>/dev/null || true
pkill -f "Socorin Dev.app" 2>/dev/null || true
sleep 1

# 2. Remove duplicate instances from ~/Applications
rm -rf "$HOME/Applications/Socorin Dev.app" "$HOME/Applications/Socorin.app"

LSREGISTER="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
# 3. Hide target bundles from Spotlight & LaunchServices
./scripts/spotlight-hide-bundles.sh

SOURCE_BUNDLE="src-tauri/target/release/bundle/macos.noindex/Socorin Dev.app"
if [ ! -d "$SOURCE_BUNDLE" ]; then
  SOURCE_BUNDLE="src-tauri/target/release/bundle/macos/Socorin Dev.app"
fi

if [ ! -d "$SOURCE_BUNDLE" ]; then
  echo "Error: Release bundle not found. Run a build first." >&2
  exit 1
fi

# 4. Install cleanly to /Applications
DEST="/Applications/Socorin Dev.app"
echo "Installing to $DEST..."
if [ -d "$DEST" ]; then
  if [ -x "$LSREGISTER" ]; then
    "$LSREGISTER" -u "$DEST" 2>/dev/null || true
  fi
  rm -rf "$DEST"
fi

cp -R "$SOURCE_BUNDLE" "$DEST"

# 5. Sign with entitlements
ENTITLEMENTS_FLAG=()
if [ -f "src-tauri/Entitlements.plist" ]; then
  ENTITLEMENTS_FLAG=(--entitlements "src-tauri/Entitlements.plist")
fi

# Sign with a STABLE identity. Ad-hoc ("-") signing gives every rebuild a new
# code hash, which makes macOS silently drop the Screen Recording / Microphone
# grant (the toggle can look ON but the new build is refused). A self-signed
# local certificate keeps the designated requirement the same across builds.
IDENTITY="Socorin Dev Local"
KEYCHAIN="$HOME/Library/Keychains/login.keychain-db"
if ! security find-identity -p codesigning "$KEYCHAIN" 2>/dev/null | grep -q "$IDENTITY"; then
  echo "Creating local code-signing certificate '$IDENTITY'..."
  TMP="$(mktemp -d)"
  cat > "$TMP/cert.cnf" <<CNF
[req]
distinguished_name=dn
x509_extensions=ext
prompt=no
[dn]
CN=$IDENTITY
[ext]
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,codeSigning
basicConstraints=critical,CA:false
CNF
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -config "$TMP/cert.cnf" -keyout "$TMP/k.pem" -out "$TMP/c.pem" >/dev/null 2>&1
  openssl pkcs12 -export -inkey "$TMP/k.pem" -in "$TMP/c.pem" -out "$TMP/c.p12" -passout pass:socorin -legacy >/dev/null 2>&1 \
    || openssl pkcs12 -export -inkey "$TMP/k.pem" -in "$TMP/c.pem" -out "$TMP/c.p12" -passout pass:socorin >/dev/null 2>&1
  security import "$TMP/c.p12" -k "$KEYCHAIN" -P socorin -T /usr/bin/codesign >/dev/null
  # May show one macOS trust prompt (your login password).
  security add-trusted-cert -p codeSign -k "$KEYCHAIN" "$TMP/c.pem" || true
  rm -rf "$TMP"
  # The old grants belong to the ad-hoc builds and never match again; clear
  # them once so the new identity can be granted cleanly. Later rebuilds keep
  # the same identity, so their grants survive and are not reset.
  tccutil reset ScreenCapture com.socorin.dev >/dev/null 2>&1 || true
  tccutil reset Microphone com.socorin.dev >/dev/null 2>&1 || true
  echo "Reset old Screen Recording / Microphone entries (one time only)."
fi
if security find-identity -p codesigning "$KEYCHAIN" 2>/dev/null | grep -q "$IDENTITY"; then
  SIGN_ID="$IDENTITY"
else
  echo "Warning: no stable signing identity; falling back to ad-hoc (permissions will reset on each build)." >&2
  SIGN_ID="-"
fi

codesign --force --deep --sign "$SIGN_ID" "${ENTITLEMENTS_FLAG[@]}" "$DEST"

if [ -x "$LSREGISTER" ]; then
  "$LSREGISTER" -f "$DEST"
fi

# Remove the build copy so only /Applications/Socorin Dev.app exists.
rm -rf "$SOURCE_BUNDLE"

echo "Successfully installed single instance to $DEST"
open "$DEST"
