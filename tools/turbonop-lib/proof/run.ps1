# The whole proof run: builds (lib.exe, fold, fold-types), their links
# measured, every program linked, their test suites, and the comparison.
#
#   powershell -File run.ps1 -Root Z:\jm\tlproof2 -LlvmSrc Z:\jm\dev\llvm-project `
#       [-TurbonopLibFromMain Z:\jm\dev\turbonop-utilities] [-TurbonopLib <turbonop-lib.exe>] `
#       [-Build fold,fold-types] [-Fresh] [-TypesFlags '/TURBONOP:compact']
#
# -TurbonopLibFromMain builds turbonop-lib from that repository's origin/main
# (fetched now) in a worktree of its own (-TurbonopLibWorktree, by default
# <Root>\turbonop-lib-main) into
# <Root>\target-main. -Build names the modes to build (all three by default;
# the others' build directories are used as they are); -Fresh deletes their
# build directories first, so they are built from scratch. Every step has a
# timeout (proof.py's --timeout). Logs and results go under -Root.
param(
    [Parameter(Mandatory = $true)][string]$Root,
    [string]$TurbonopLib,
    [string]$TurbonopLibFromMain,
    [int]$Jobs = [Environment]::ProcessorCount,
    [int]$LinkJobs = 4,
    [string[]]$Modes = @('base', 'fold', 'fold-types'),
    [string[]]$Build = @('base', 'fold', 'fold-types'),
    [string[]]$Suites = @('check-llvm', 'check-lld', 'check-clang'),
    [string]$TypesFlags = '/TURBONOP:fold=identical /TURBONOP:precomp=library',
    [string]$LlvmSrc = $env:LLVM_SRC,
    [string]$TurbonopLibWorktree,
    [double]$Budget = 0.5,
    [switch]$Fresh
)
$ErrorActionPreference = 'Continue'
if ($LlvmSrc) { $env:LLVM_SRC = $LlvmSrc }
# (powershell -File passes "fold,fold-types" as one string: split lists.)
$Modes = @($Modes | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
$Build = @($Build | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
$Suites = @($Suites | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
"modes $($Modes -join ' '); build $($Build -join ' '); suites $($Suites -join ' ')"
$proof = Join-Path $PSScriptRoot 'proof.py'
$results = Join-Path $Root 'results'
New-Item -ItemType Directory -Force $results | Out-Null
function Step($name) { "=== $(Get-Date -Format s) $name" }

if ($TurbonopLibFromMain) {
    Step "turbonop-lib from origin/main of $TurbonopLibFromMain"
    $wt = if ($TurbonopLibWorktree) { $TurbonopLibWorktree } else { Join-Path $Root 'turbonop-lib-main' }
    git -C $TurbonopLibFromMain fetch -q origin
    if (Test-Path $wt) { git -C $wt checkout -q --detach origin/main }
    else { git -C $TurbonopLibFromMain worktree add --detach $wt origin/main }
    "turbonop-lib commit $(git -C $wt rev-parse HEAD)"
    $env:CARGO_TARGET_DIR = Join-Path $Root 'target-main'
    Push-Location $wt
    cargo build --release -p turbonop-lib -p hexcavator
    $rc = $LASTEXITCODE
    Pop-Location
    if ($rc) { "cargo build: exit $rc"; exit 1 }
    $TurbonopLib = Join-Path $env:CARGO_TARGET_DIR 'release\turbonop-lib.exe'
}
if (-not $TurbonopLib -and ($Build | Where-Object { $_ -ne 'base' })) { 'no turbonop-lib given'; exit 1 }

# Programs that a folded build's incremental link may fail to make
# (LNK1140 with min-saving=0; see docs/turbonop-lib-guide.md), in an order that
# links what others need first.
$big = 'bin/libclang.dll', 'bin/clang.exe', 'bin/clang-import-test.exe', 'bin/clang-check.exe',
    'bin/clang-repl.exe', 'tools/clang/unittests/AllClangUnitTests.exe',
    'tools/clang/unittests/Interpreter/ClangReplInterpreterTests.exe', 'bin/c-index-test.exe'

foreach ($mode in $Modes) {
    $dir = Join-Path $Root "build-$mode"
    if ($Build -contains $mode) {
        if ($Fresh -and (Test-Path $dir)) {
            Step "delete $dir"
            Remove-Item -Recurse -Force $dir
        }
        Step "configure $mode"
        python -I $proof configure $mode $dir --turbonop-lib "$TurbonopLib" --link-jobs $LinkJobs --types-flags "$TypesFlags"
        Get-Content (Join-Path $dir 'proof-mode.json') -ErrorAction SilentlyContinue
        Copy-Item (Join-Path $dir 'proof-mode.json') "$results\mode-$mode.json" -ErrorAction SilentlyContinue
        Step "build $mode"
        python -I $proof build $mode $dir -j $Jobs -k --timeout 28800
        Step "stats $mode"
        python -I $proof stats $dir --json "$results\stats-$mode.json" --sizes "$results\sizes-$mode.json" | Out-Null
        Step "relink $mode"
        python -I $proof relink $dir "$Root\relink\$mode-inc" bin/clang.exe bin/lld.exe --json "$results\relink-$mode-inc.json"
        python -I $proof relink $dir "$Root\relink\$mode-noinc" bin/clang.exe bin/lld.exe --link-opt=/INCREMENTAL:NO --json "$results\relink-$mode-noinc.json"
    }
    # What the build couldn't link, linked with /INCREMENTAL:NO.
    $failed = @(Select-String -Path "$dir\proof-build.log" -Pattern '^FAILED: \[code=\S+\] (\S+)' -ErrorAction SilentlyContinue |
        ForEach-Object { $_.Matches[0].Groups[1].Value })
    $todo = @($big | Where-Object { ($failed -contains $_) -or -not (Test-Path (Join-Path $dir $_)) })
    if ($todo.Count) {
        Step "link-noinc $mode $($todo -join ' ')"
        python -I $proof link-noinc $dir @todo
    }
    Select-String -Path "$dir\proof-build.log" -Pattern 'turbonop-lib:' -ErrorAction SilentlyContinue | ForEach-Object Line
}
foreach ($mode in $Modes | Where-Object { $_ -ne 'base' }) {
    if ($Build -contains $mode) {
        Step "libtimes $mode"
        python -I $proof libtimes "$Root\build-base" "$Root\build-$mode" --json "$results\libtimes-$mode.json"
    }
    # Folded, with synthesized members within -Budget of each library's
    # members, before any suite runs.
    Step "members $mode"
    python -I $proof members "$Root\build-base" "$Root\build-$mode" --budget $Budget --json "$results\members-$mode.json"
    $rc = $LASTEXITCODE
    $folded = @(Get-Content "$results\members-$mode.json" -Raw | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_.synthesized -gt 0 }).Count
    # (The budget is compact's, so only fold-types must keep it.)
    if (($rc -and $mode -eq 'fold-types') -or -not $folded) { "members ${mode}: over the budget, or nothing folded ($folded libraries folded): stopping"; exit 1 }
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
