# SPDX-License-Identifier: MIT
# Windows host smoke tests. No SDK activation or administrator rights required.
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [string]$BuildDirectory = '',
    [string]$LwipSource = '',
    [string]$Generator = 'Visual Studio 17 2022'
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if (-not $BuildDirectory) {
    $BuildDirectory = Join-Path $root 'build-host'
}
$BuildDirectory = [IO.Path]::GetFullPath($BuildDirectory)
if ($LwipSource) {
    $LwipSource = (Resolve-Path -LiteralPath $LwipSource).Path
}

function Find-PemCMake {
    $installed = Get-Command cmake.exe -ErrorAction SilentlyContinue
    if ($installed) { return $installed.Source }

    $candidates = @()
    if ($env:IDF_TOOLS_PATH) { $candidates += Join-Path $env:IDF_TOOLS_PATH 'cmake' }
    if ($env:SystemDrive) { $candidates += Join-Path ($env:SystemDrive + '\') 'Espressif\tools\cmake' }
    foreach ($location in $candidates) {
        if (-not (Test-Path -LiteralPath $location)) { continue }
        $found = Get-ChildItem -LiteralPath $location -Directory |
            Where-Object { $_.Name -match '^\d+\.\d+\.\d+$' } |
            Sort-Object -Property { [version]$_.Name } -Descending
        foreach ($version in $found) {
            $path = Join-Path $version.FullName 'bin\cmake.exe'
            if (Test-Path -LiteralPath $path) { return $path }
        }
    }
    $locator = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $locator) {
        $vs = & $locator -latest -products '*' -property installationPath
        if ($vs) {
            $path = Join-Path $vs 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
            if (Test-Path -LiteralPath $path) { return $path }
        }
    }
    throw 'Please put CMake 3.20 or newer on PATH.'
}

$cmake = Find-PemCMake
$ctest = Join-Path (Split-Path -Parent $cmake) 'ctest.exe'
$options = @('-DPEM_BUILD_TESTS=ON', '-DPEM_BUILD_EXAMPLES=ON', "-DPEM_TEST_LWIP_SRC=$LwipSource")
if ($Generator -notmatch '^(Visual Studio|Ninja Multi-Config)') {
    $options += "-DCMAKE_BUILD_TYPE=$Configuration"
}
& $cmake -S $root -B $BuildDirectory -G $Generator @options
if ($LASTEXITCODE -ne 0) { throw 'CMake configuration failed.' }
& $cmake --build $BuildDirectory --config $Configuration --parallel 4
if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }
& $ctest --test-dir $BuildDirectory -C $Configuration --output-on-failure
if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }
