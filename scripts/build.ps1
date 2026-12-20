<#
.SYNOPSIS
    Builds and tests AgentGuard on Windows (or anywhere PowerShell runs).

.DESCRIPTION
    The same steps as the Makefile, for machines without make.

      .\scripts\build.ps1                     # build .\agentguard.exe
      .\scripts\build.ps1 -Target check       # gofmt, go vet, tests, race detector
      .\scripts\build.ps1 -Target dist -Version 1.1.0

    If scripts are blocked, run it as:
      powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
#>
param(
    [ValidateSet('build', 'test', 'race', 'vet', 'fmt', 'check', 'dist', 'clean')]
    [string]$Target = 'build',
    [string]$Version = '1.1.0'
)

$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

$Module = 'github.com/NamanSharma2112/AgentGuard'
$LdFlags = "-s -w -X $Module/internal/cli.version=$Version"
$Dist = 'dist'

# Native commands do not stop the script on failure; check each exit code.
function Invoke-Go {
    & go @args
    if ($LASTEXITCODE -ne 0) { throw "go $($args -join ' ') failed with exit code $LASTEXITCODE" }
}

function Invoke-Build([string]$Output) {
    Invoke-Go build -trimpath -ldflags $LdFlags -o $Output ./cmd/agentguard
}

function Test-Format {
    $unformatted = & gofmt -l .
    if ($LASTEXITCODE -ne 0) { throw 'gofmt failed' }
    if ($unformatted) { throw "not gofmt-formatted:`n$($unformatted -join "`n")" }
}

# The race detector needs cgo and a C compiler; skip it when there is none.
function Invoke-Race {
    if ((& go env CGO_ENABLED) -ne '1') {
        Write-Warning 'skipping the race detector: it needs cgo (CGO_ENABLED=1 and a C compiler)'
        return
    }
    Invoke-Go test -race ./...
}

# Release archives, SHA256SUMS, checksums.json and the npm package, built by
# the same Go program the release workflow uses (scripts/release).
function Invoke-Dist {
    if (Test-Path $Dist) { Remove-Item -Recurse -Force $Dist }
    Invoke-Go run ./scripts/release -version $Version -out $Dist
}

switch ($Target) {
    'build' { Invoke-Build 'agentguard.exe' }
    'test'  { Invoke-Go test ./... }
    'race'  { Invoke-Race }
    'vet'   { Invoke-Go vet ./... }
    'fmt'   { Test-Format }
    'check' { Test-Format; Invoke-Go vet ./...; Invoke-Go test ./...; Invoke-Race }
    'dist'  { Invoke-Dist }
    'clean' {
        foreach ($p in @($Dist, 'agentguard', 'agentguard.exe')) {
            if (Test-Path $p) { Remove-Item -Recurse -Force $p }
        }
    }
}
