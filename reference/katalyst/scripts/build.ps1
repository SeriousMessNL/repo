# Build both katalyst targets and stage them under dist/.
#
#   4ea8 (default)  -> dist/4ea8/Module.dll   verified Luau layer, engine offsets fail closed
#   a6be            -> dist/a6be/Module.dll   the module's native, fully populated offset set
#
# Usage: powershell -ExecutionPolicy Bypass -File scripts/build.ps1
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$solution = Join-Path $root "Module\Katalyst.sln"

function Find-MSBuild {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $path = & $vswhere -latest -requires Microsoft.Component.MSBuild -find "MSBuild\**\Bin\MSBuild.exe" |
            Select-Object -First 1
        if ($path) { return $path }
    }
    $candidates = Get-ChildItem "${env:ProgramFiles(x86)}\Microsoft Visual Studio" -Recurse -Filter MSBuild.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match "\\MSBuild\\Current\\Bin\\MSBuild.exe$" } |
        Sort-Object FullName -Descending
    if ($candidates) { return $candidates[0].FullName }
    $fallback = "${env:ProgramFiles}\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe"
    if (Test-Path $fallback) { return $fallback }
    throw "MSBuild not found"
}

$msbuild = Find-MSBuild
Write-Host "msbuild: $msbuild"

function Build-Target([string]$name, [string]$flag) {
    $msbuildArgs = @($solution, "/p:Configuration=Release", "/p:Platform=x64", "/m", "/nologo", "/v:minimal")
    if ($flag) { $msbuildArgs += "/p:KatalystTargetA6be=$flag" }
    Write-Host "=== $name ==="
    & $msbuild @msbuildArgs
    if ($LASTEXITCODE -ne 0) { throw "$name build failed ($LASTEXITCODE)" }
    $out = Join-Path $root "dist\$name"
    New-Item -ItemType Directory -Force -Path $out | Out-Null
    Copy-Item (Join-Path $root "Module\x64\Release\Module.dll") (Join-Path $out "Module.dll") -Force
    Write-Host "staged dist\$name\Module.dll"
}

Build-Target "a6be" "1"
Build-Target "4ea8" "0"

& python (Join-Path $PSScriptRoot "check_offsets.py")
if ($LASTEXITCODE -ne 0) { throw "offset check failed" }

Get-ChildItem (Join-Path $root "dist") -Recurse -Filter Module.dll |
    Select-Object FullName, Length, LastWriteTime
