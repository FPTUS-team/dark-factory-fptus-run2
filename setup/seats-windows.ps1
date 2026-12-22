# Creates the lead and the three builders on a Windows machine with Band Desktop and Claude
# Code signed in. Run it yourself in a normal terminal: Band lets only a person add seats.
param([string]$Root = (Split-Path (Split-Path $PSScriptRoot)))
$band = Join-Path $env:LOCALAPPDATA 'Programs\jam\bin\band.exe'
$repo = (git -C (Split-Path $PSScriptRoot) remote get-url origin)
$seats = [ordered]@{ 'lead' = 'claude-opus-5-5'; 'builder-a' = 'claude-sonnet-5-5'
                     'builder-b' = 'claude-sonnet-5-5'; 'builder-c' = 'claude-sonnet-5-5' }
foreach ($seat in $seats.Keys) {
    $clone = Join-Path $Root "seats\$seat"
    if (-not (Test-Path $clone)) { git clone -q $repo $clone }
    git -C $clone pull -q --ff-only
    git -C $clone config user.name $seat
    git -C $clone config user.email "$seat@fptus.invalid"
    & $band agent create --name $seat --handle $seat --cwd $clone `
        --transport claude-code-cli --spawn-command claude `
        --runtime-model $seats[$seat] --runtime-effort high `
        --git-author-name $seat --git-author-email "$seat@fptus.invalid" `
        --instructions-file (Join-Path $clone "mandates\$seat.md")
    if ($LASTEXITCODE -ne 0) { Write-Host "$seat FAILED" -ForegroundColor Red }
    else { Write-Host "$seat created" -ForegroundColor Green }
}
& $band list
