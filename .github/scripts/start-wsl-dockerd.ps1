# Idempotently ensure a Linux dockerd runs inside WSL2 and is reachable from
# the Windows docker CLI over TCP.
#
# Callable from any job step (PowerShell via `pwsh -File`, or bash with
# `pwsh -NoProfile -NonInteractive -File`). Safe to run repeatedly: if the
# daemon is already reachable it is a fast-path no-op; otherwise it writes the
# WSL idle settings, (re)installs the distro if missing and (re)launches
# dockerd, then finds an endpoint the *Windows* CLI can actually dial and
# publishes it (GITHUB_ENV + a file the test step sources).

$ErrorActionPreference = 'Stop'
$Distro = 'Ubuntu'

function Test-WindowsDocker {
    docker info *> $null
    if ($LASTEXITCODE -ne 0) { return $false }
    $os = (docker info --format '{{.OSType}}' 2>$null | Out-String).Trim()
    return ($os -eq 'linux')
}

function Publish-Host {
    $file = Join-Path $env:GITHUB_WORKSPACE '.start-wsl-dockerd.host'
    Set-Content -Path $file -Value $env:DOCKER_HOST -NoNewline
    Add-Content -Path $env:GITHUB_ENV -Value "DOCKER_HOST=$env:DOCKER_HOST"
}

if ($env:DOCKER_HOST -and (Test-WindowsDocker)) {
    Write-Host "dockerd already reachable at $env:DOCKER_HOST"
    Publish-Host
    exit 0
}

$env:DOCKER_HOST = 'tcp://localhost:2375'
if (Test-WindowsDocker) {
    Write-Host "dockerd reachable via the WSL relay at $env:DOCKER_HOST"
    Publish-Host
    exit 0
}

$wslConfig = Join-Path $env:USERPROFILE '.wslconfig'
if (-not (Test-Path $wslConfig) -or
    -not (Get-Content $wslConfig -Raw -ErrorAction SilentlyContinue |
          Select-String -Quiet 'vmIdleTimeout')) {
    Set-Content -Path $wslConfig -Encoding ascii -Value @'
[wsl2]
# Keep the VM (and the background dockerd) alive across job steps.
vmIdleTimeout=2147483647
'@
    wsl.exe --shutdown
    Write-Host "wrote $wslConfig (vmIdleTimeout), reset WSL"
}

wsl.exe -d $Distro -u root -e true 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "installing $Distro (first boot on this runner)"
    wsl.exe --install $Distro --no-launch
}

$dockerdSetup = @'
set -eux
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io
service docker stop >/dev/null 2>&1 || true
pkill -x dockerd >/dev/null 2>&1 || true
nohup dockerd --host=unix:///var/run/docker.sock --host=tcp://0.0.0.0:2375 >/tmp/dockerd.log 2>&1 </dev/null &
nohup sleep 21600 >/dev/null 2>&1 </dev/null &
for i in $(seq 1 30); do docker info >/dev/null 2>&1 && break; sleep 2; done
# end
'@.Replace("`r`n", "`n").Replace("`r", "`n")

$dockerdSetup | wsl.exe -d $Distro -u root -- bash -s
if ($LASTEXITCODE -ne 0) {
    wsl.exe -d $Distro -u root -- cat /tmp/dockerd.log
    throw "WSL2 dockerd (re)start failed"
}

$candidates = @('tcp://localhost:2375', 'tcp://127.0.0.1:2375')
$wslIpRaw = (wsl.exe -d $Distro -u root -- hostname -I 2>$null | Out-String).Trim()
foreach ($ip in ($wslIpRaw -split '\s+' | Where-Object { $_ })) {
    $candidates += "tcp://${ip}:2375"
}

$deadline = (Get-Date).AddSeconds(90)
$working = $null
while (-not $working) {
    foreach ($h in $candidates) {
        $env:DOCKER_HOST = $h
        if (Test-WindowsDocker) {
            $working = $h
            break
        }
    }
    if ($working) { break }
    if ((Get-Date) -gt $deadline) {
        wsl.exe -d $Distro -u root -- cat /tmp/dockerd.log
        throw "Windows docker CLI cannot reach the WSL dockerd (tried: $($candidates -join ', '))"
    }
    Start-Sleep -Seconds 2
}
Write-Host "dockerd ready at $env:DOCKER_HOST (OSType=linux)"
Publish-Host
exit 0
