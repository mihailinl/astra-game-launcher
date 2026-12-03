#!/usr/bin/env bash
# Rebuilds assets/doorstop3-entry/Astra.Doorstop3Entry.dll from its source and fails when the bytes
# differ from the committed file. `--update` writes the new bytes over it instead.
# Build output and the NuGet cache stay under ${AGL_BUILD_TMP:-$HOME/buildfs/tmp}.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
src="$here/assets/doorstop3-entry"
base="${AGL_BUILD_TMP:-$HOME/buildfs/tmp}/doorstop3-entry-build"
export NUGET_PACKAGES="$base/nuget"
export DOTNET_CLI_HOME="$base/home"
export DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
work="$base/work"
rm -rf "$work"
mkdir -p "$work"
# Built from a copy, so no obj/ or bin/ ever appears in the repo.
cp "$src/Astra.Doorstop3Entry.csproj" "$src/Entrypoint.cs" "$work/"
dotnet build "$work/Astra.Doorstop3Entry.csproj" -c Release -o "$work/out" -v quiet -nologo >&2
built="$work/out/Astra.Doorstop3Entry.dll"
committed="$src/Astra.Doorstop3Entry.dll"
if [ "${1:-}" = "--update" ]; then
  cp "$built" "$committed"
elif ! cmp -s "$built" "$committed"; then
  echo "Astra.Doorstop3Entry.dll differs from a fresh build: $(sha256sum "$built" | cut -d' ' -f1) vs $(sha256sum "$committed" | cut -d' ' -f1)" >&2
  rm -rf "$work"
  exit 1
fi
sha256sum "$committed" | cut -d' ' -f1
rm -rf "$work"
