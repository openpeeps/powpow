# Build libpowpow (the powpow C ABI library) as a shared and/or static library.
#
# Usage (from the repository root):
#   powershell -File scripts/build-lib.ps1 [-Dynamic] [-Static]
#                                          [-OutDir dist/lib]
#                                          [-Feature ntls] [-Define NAME=VALUE]
#
# Defaults: both builds, output to dist/lib/. Prefers `clue` when present
# (it resolves per-package compiler configuration), falls back to `nim c`.
# Produces libpowpow.dll (+ libpowpow.dll.a import library via MinGW) and
# libpowpow.a. See bindings/README.md for consumer linker flags.
[CmdletBinding()]
param(
  [switch]$Dynamic,
  [switch]$Static,
  [string]$OutDir = "dist/lib",
  [string[]]$Feature = @(),
  [string[]]$Define = @()
)

$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

if (-not $Dynamic -and -not $Static) {
  $Dynamic = $true
  $Static = $true
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$extra = @()
foreach ($f in $Feature) { $extra += "--features:$f" }
foreach ($d in $Define) { $extra += "-d:$d" }

function Build-One([string]$App, [string]$Ext) {
  # Build directly to the final artifact name so any embedded library
  # identity (install name / SONAME) matches the shipped file name.
  $target = Join-Path $OutDir "libpowpow.$Ext"
  foreach ($p in @($target, "$target.$Ext")) {
    if (Test-Path $p) { Remove-Item -Force $p }
  }

  if (Get-Command clue -ErrorAction SilentlyContinue) {
    & clue build bindings/libpowpow.nim --app:$App --threads:on `
      -d:release --opt:speed @extra --out:$target
  } else {
    & nim c --app:$App --threads:on -d:release --opt:speed `
      @extra --out:$target bindings/libpowpow.nim
  }
  if ($LASTEXITCODE -ne 0) { throw "library build failed ($App)" }

  if (-not (Test-Path $target) -and (Test-Path "$target.$Ext")) {
    Move-Item -Force "$target.$Ext" $target
  }
  if (-not (Test-Path $target)) { throw "library artifact not found for $App in $OutDir" }

  if (Test-Path "$target.a") { Move-Item -Force "$target.a" (Join-Path $OutDir "libpowpow.a") }
  if (Test-Path "$target.dll.a") { Move-Item -Force "$target.dll.a" (Join-Path $OutDir "libpowpow.dll.a") }
  Write-Host "built $target"
}

if ($Dynamic) { Build-One "lib" "dll" }
if ($Static) { Build-One "staticlib" "a" }
