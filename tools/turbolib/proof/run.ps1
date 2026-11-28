# The whole proof run: three builds (lib.exe, fold, fold-types), their
# links measured, every program linked, and their test suites.
#
#   powershell -File run.ps1 -Root Z:\jm\tlproof2 -Turbolib Z:\jm\tlproof2\target\release\turbolib.exe
#
# Each step has its own timeout (proof.py's --timeout). Logs and results go
# under -Root; builds in <Root>\build-<mode>.
param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$Turbolib,
    [int]$Jobs = [Environment]::ProcessorCount,
    [int]$LinkJobs = 4,
    [string[]]$Modes = @('base', 'fold', 'fold-types'),
    [string[]]$Suites = @('check-llvm', 'check-lld', 'check-clang'),
    [string]$LlvmSrc = $env:LLVM_SRC,
    [switch]$SkipBuild
)
$ErrorActionPreference = 'Continue'
if ($LlvmSrc) { $env:LLVM_SRC = $LlvmSrc }
$proof = Join-Path $PSScriptRoot 'proof.py'
$results = Join-Path $Root 'results'
New-Item -ItemType Directory -Force $results | Out-Null
function Step($name) { "=== $(Get-Date -Format s) $name" }
# Programs that a folded build's incremental link can't make (LNK1140; see
# docs/turbolib-guide.md), in an order that links what others need first.
$big = 'bin/libclang.dll', 'bin/clang.exe', 'bin/clang-import-test.exe', 'bin/clang-check.exe',
    'bin/clang-repl.exe', 'tools/clang/unittests/AllClangUnitTests.exe',
    'tools/clang/unittests/Interpreter/ClangReplInterpreterTests.exe', 'bin/c-index-test.exe'

foreach ($mode in $Modes) {
    $dir = Join-Path $Root "build-$mode"
    if (-not $SkipBuild) {
        Step "configure $mode"
        python -I $proof configure $mode $dir --turbolib $Turbolib --link-jobs $LinkJobs
        Step "build $mode"
        python -I $proof build $mode $dir -j $Jobs -k --timeout 28800
    }
    Step "stats $mode"
    python -I $proof stats $dir --json "$results\stats-$mode.json" --sizes "$results\sizes-$mode.json" | Out-Null
    Step "relink $mode"
    python -I $proof relink $dir "$Root\relink\$mode-inc" bin/clang.exe bin/lld.exe --json "$results\relink-$mode-inc.json"
    python -I $proof relink $dir "$Root\relink\$mode-noinc" bin/clang.exe bin/lld.exe --link-opt=/INCREMENTAL:NO --json "$results\relink-$mode-noinc.json"
    # What the build couldn't link, linked with /INCREMENTAL:NO.
    $failed = @(Select-String -Path "$dir\proof-build.log" -Pattern '^FAILED: \[code=\S+\] (\S+)' -ErrorAction SilentlyContinue |
        ForEach-Object { $_.Matches[0].Groups[1].Value })
    $todo = @($big | Where-Object { ($failed -contains $_) -or -not (Test-Path (Join-Path $dir $_)) })
    if ($todo.Count) {
        Step "link-noinc $mode $($todo -join ' ')"
        python -I $proof link-noinc $dir @todo
    }
}
foreach ($mode in $Modes) {
    $dir = Join-Path $Root "build-$mode"
    Step "tests $mode"
    python -I $proof test $mode $dir "$results\tests-$mode" @Suites --lit-only -j $Jobs --timeout 43200
}
foreach ($mode in $Modes | Where-Object { $_ -ne 'base' }) {
    Step "compare $mode"
    python -I $proof compare "$results\tests-base" "$results\tests-$mode"
}
Step 'done'
