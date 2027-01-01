#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
swift build -c release
APP=dist/ReleaseSecurityReview.app
mkdir -p "$APP/Contents/MacOS"
cp .build/release/VibeSecurity "$APP/Contents/MacOS/VibeSecurity"
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>CFBundleExecutable</key><string>VibeSecurity</string><key>CFBundleIdentifier</key><string>com.koach08.release-security-review</string><key>CFBundleName</key><string>Release Security Review</string><key>CFBundlePackageType</key><string>APPL</string><key>CFBundleShortVersionString</key><string>0.1.0</string><key>LSMinimumSystemVersion</key><string>14.0</string><key>NSPrincipalClass</key><string>NSApplication</string></dict></plist>
PLIST
if [ "${1:-}" = "--run" ]; then open -n "$APP"; fi
