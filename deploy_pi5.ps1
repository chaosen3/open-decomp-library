param(
    [int]$Tag = 1,
    [string]$Profile = 'commons',
    [int]$Port = 8096,
    [string]$BaseUrl = 'https://odl.hashemlabs.com',
    [string]$ContextTar = '',
    [ValidateSet('', '0', '1')][string]$RequestLog = '',
    [switch]$BuildOnly
)
# Deploy The Open Decompilation Library to a Portainer Docker endpoint as its own standalone stack.
# Token is loaded from user env var PORTAINER_TOKEN via ptn_lib.ps1 and never printed.
$ErrorActionPreference = 'Stop'
$ENVID = if ($env:ODL_PORTAINER_ENV) { [int]$env:ODL_PORTAINER_ENV } else { 12 }
$STACK_NAME = 'open-decomp-library'
$IMAGE = "open-decomp-library:$Tag"
$CHECKER_IMAGE = "open-decomp-library-checker:$Tag"
$CHECKER_WIN_IMAGE = "open-decomp-library-checker-win:$Tag"
if (-not $BaseUrl) { $BaseUrl = "http://127.0.0.1:${Port}" }

$repo = $PSScriptRoot
$ptnLib = Join-Path (Split-Path $repo -Parent) 'tools\ptn_lib.ps1'
if (-not (Test-Path $ptnLib)) { throw "ptn_lib.ps1 not found at $ptnLib" }
. $ptnLib

# 1. Build context tar from committed git HEAD if not supplied
if (-not $ContextTar) {
    $head = (git -C $repo rev-parse --short HEAD).Trim()
    $ContextTar = Join-Path $env:TEMP "odl_ctx_${Tag}_${head}.tar"
    Remove-Item $ContextTar -Force -ErrorAction SilentlyContinue
    git -C $repo archive --format=tar -o $ContextTar HEAD
    "context: commit $head ($([math]::Round((Get-Item $ContextTar).Length / 1KB)) KB) -> $ContextTar"
}
if (-not (Test-Path $ContextTar)) { throw "Context tar missing: $ContextTar" }

# 2. Build linux/arm64 web + sidecar checker images on Portainer Docker endpoint via API
$dk = "$PB/endpoints/$ENVID/docker"
"building $IMAGE (linux/arm64) on env $ENVID..."
$out = Invoke-WebRequest -SkipCertificateCheck -Method Post `
    -Uri "$dk/build?t=${IMAGE}&rm=1&forcerm=1&platform=linux/arm64" `
    -Headers $PH -ContentType 'application/x-tar' -InFile $ContextTar -TimeoutSec 600
$lines = @($out.Content -split "`n" | Where-Object { $_.Trim() })
$last = $lines | Select-Object -Last 1
"build last line: $last"
if ($out.Content -match '"errorDetail"') { throw "Docker build failed: $last" }

"building $CHECKER_IMAGE (linux/arm64, Dockerfile.checker) on env $ENVID..."
$chkOut = Invoke-WebRequest -SkipCertificateCheck -Method Post `
    -Uri "$dk/build?t=${CHECKER_IMAGE}&dockerfile=Dockerfile.checker&rm=1&forcerm=1&platform=linux/arm64" `
    -Headers $PH -ContentType 'application/x-tar' -InFile $ContextTar -TimeoutSec 900
$chkLines = @($chkOut.Content -split "`n" | Where-Object { $_.Trim() })
$chkLast = $chkLines | Select-Object -Last 1
"checker build last line: $chkLast"
if ($chkOut.Content -match '"errorDetail"') { throw "Checker Docker build failed: $chkLast" }

"building $CHECKER_WIN_IMAGE (linux/arm64, Dockerfile.checker-win) on env $ENVID..."
$winOut = Invoke-WebRequest -SkipCertificateCheck -Method Post `
    -Uri "$dk/build?t=${CHECKER_WIN_IMAGE}&dockerfile=Dockerfile.checker-win&rm=1&forcerm=1&platform=linux/arm64" `
    -Headers $PH -ContentType 'application/x-tar' -InFile $ContextTar -TimeoutSec 900
$winLines = @($winOut.Content -split "`n" | Where-Object { $_.Trim() })
$winLast = $winLines | Select-Object -Last 1
"checker-win build last line: $winLast"
if ($winOut.Content -match '"errorDetail"') { throw "Checker-Win Docker build failed: $winLast" }
if ($BuildOnly) { return }

# 3. Compose definition (completely separate container, volume, port, and Watchtower opt-out)
$compose = @"
services:
  odl:
    platform: linux/arm64
    image: $IMAGE
    container_name: open-decomp-library
    restart: unless-stopped
    environment:
      ODL_HOST: 0.0.0.0
      ODL_PORT: "8080"
      ODL_DB: /data/odl.sqlite3
      ODL_FACTS: /data/facts
      ODL_PROFILE: $Profile
      ODL_BASE_URL: $BaseUrl
      ODL_ADMINS: `${ODL_ADMINS:-chaosen3}
      ODL_OPEN_MEMBERSHIP: `${ODL_OPEN_MEMBERSHIP:-1}
      ODL_TRUST_PROXY: "1"
      ODL_BACKUP_HOURS: "24"
      ODL_BACKUP_KEEP: "14"
      ODL_REQUEST_LOG: `${ODL_REQUEST_LOG:-}
      ODL_PAGES_AT_ONCE: `${ODL_PAGES_AT_ONCE:-}
      ODL_FN_PAGES_AT_ONCE: `${ODL_FN_PAGES_AT_ONCE:-}
      ODL_SYMBOL_PAGES_AT_ONCE: `${ODL_SYMBOL_PAGES_AT_ONCE:-}
      GITHUB_CLIENT_ID: `${GITHUB_CLIENT_ID:-}
      GITHUB_CLIENT_SECRET: `${GITHUB_CLIENT_SECRET:-}
    ports:
      - "${Port}:8080"
    networks:
      - default
      - odl-internal
    volumes:
      - odl-data:/data
    read_only: true
    tmpfs:
      - /tmp
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    labels:
      com.centurylinklabs.watchtower.enable: "false"
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

  odl-relay:
    platform: linux/arm64
    image: $IMAGE
    container_name: open-decomp-library-relay
    restart: unless-stopped
    depends_on:
      - odl
    user: "10002:10002"
    command:
      - python
      - -m
      - odl
      - checker-relay
      - --spool
      - /spool
    environment:
      ODL_URL: http://odl:8080
      ODL_CHECKER_INTERVAL: "30"
      ODL_CHECKER_KEY: `${ODL_CHECKER_KEY:-}
    networks:
      - odl-internal
    volumes:
      - odl-spool:/spool
    read_only: true
    tmpfs:
      - /tmp:rw,noexec,nosuid,size=32m
    mem_limit: 128m
    pids_limit: 32
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    healthcheck:
      test: ["CMD-SHELL", "test -f /spool/workers/linux/capabilities.json"]
      interval: 30s
      timeout: 5s
      retries: 3
    labels:
      com.centurylinklabs.watchtower.enable: "false"
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

  odl-compiler:
    platform: linux/arm64
    image: $CHECKER_IMAGE
    container_name: open-decomp-library-compiler
    restart: unless-stopped
    network_mode: none
    volumes:
      - odl-spool:/spool
    read_only: true
    tmpfs:
      - /tmp:rw,exec,nosuid,nodev,size=256m
    mem_limit: 512m
    cpus: 1.0
    pids_limit: 64
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    healthcheck:
      test: ["CMD-SHELL", "test -f /spool/workers/linux/capabilities.json"]
      interval: 30s
      timeout: 5s
      retries: 3
    labels:
      com.centurylinklabs.watchtower.enable: "false"
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

  odl-compiler-win:
    platform: linux/arm64
    image: $CHECKER_WIN_IMAGE
    container_name: open-decomp-library-compiler-win
    restart: unless-stopped
    network_mode: none
    volumes:
      - odl-spool:/spool
      - odl-toolchains:/toolchains:ro
    read_only: true
    tmpfs:
      - /tmp:rw,exec,nosuid,nodev,size=512m
    mem_limit: 1024m
    cpus: 1.5
    pids_limit: 96
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    healthcheck:
      test: ["CMD-SHELL", "test -f /spool/workers/win/capabilities.json"]
      interval: 30s
      timeout: 5s
      retries: 3
    labels:
      com.centurylinklabs.watchtower.enable: "false"
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

networks:
  odl-internal:
    internal: true

volumes:
  odl-data:
  odl-spool:
  odl-toolchains:
"@

# 4. Create or update stack `open-decomp-library` on env 12 (never touching any other stack)
$existing = $null
foreach ($s in (PGet '/stacks')) {
    if ([int]$s.EndpointId -eq $ENVID -and [string]$s.Name -eq $STACK_NAME) {
        $existing = $s
        break
    }
}
$t0 = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

if ($existing) {
    $sid = [int]$existing.Id
    if ($sid -le 0) { throw "invalid stack id: $sid" }
    "updating existing stack $STACK_NAME (id $sid)..."
    # Backup SQLite inside running container if present
    $f = [uri]::EscapeDataString('{"name":["^/open-decomp-library$"]}')
    $c = @(PGet "/endpoints/$ENVID/docker/containers/json?filters=$f") | Select-Object -First 1
    if ($c -and $c.State -eq 'running') {
        $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmm')
        $bk = PExec $ENVID $c.Id @('python', '-c', "import sqlite3,os; p='/data/odl.sqlite3'; print('skip') if not os.path.exists(p) else (lambda s,d:(s.backup(d),d.close(),print('backup ok')))(sqlite3.connect(p),sqlite3.connect(f'/data/odl.pre-tag${Tag}-${stamp}.bak'))")
        $bk
    }
    $st = PGet "/stacks/$sid"
    $stackEnv = @()
    if ($null -ne $st.Env) { $stackEnv = @($st.Env) }
    $hasChkKey = $false
    foreach ($ev in $stackEnv) {
        if ([string]$ev.name -eq 'ODL_CHECKER_KEY' -and [string]$ev.value) { $hasChkKey = $true; break }
    }
    if (-not $hasChkKey -and $c -and $c.State -eq 'running') {
        $mintPy = "import json, odl.store as s; c=s.connect('/data/odl.sqlite3'); raw,row=s.create_api_key(c,'chaosen3',label='pi5-sidecar-checker',is_checker=True); c.commit(); c.close(); print(json.dumps({'key_id':row['key_id'],'raw':raw}))"
        $mintOut = PExec $ENVID $c.Id @('python', '-c', $mintPy)
        $jsonLine = ($mintOut -split "`n" | Where-Object { $_.Trim().StartsWith('{') } | Select-Object -Last 1).Trim()
        if ($jsonLine) {
            $parsed = $jsonLine | ConvertFrom-Json
            $stackEnv = @($stackEnv | Where-Object { [string]$_.name -ne 'ODL_CHECKER_KEY' })
            $stackEnv += @{ name = 'ODL_CHECKER_KEY'; value = [string]$parsed.raw }
            "provisioned sidecar ODL_CHECKER_KEY id=$($parsed.key_id) into stack env (value suppressed)"
        }
    }
    if ($RequestLog) {
        # the request log (no addresses) stays as the stack has it unless -RequestLog 1 or 0 is given
        $stackEnv = @($stackEnv | Where-Object { [string]$_.name -ne 'ODL_REQUEST_LOG' })
        $stackEnv += @{ name = 'ODL_REQUEST_LOG'; value = $RequestLog }
        "request log: ODL_REQUEST_LOG=$RequestLog in the stack's settings"
    }
    $body = @{ stackFileContent = $compose; env = $stackEnv; prune = $true; pullImage = $false } | ConvertTo-Json -Depth 6
    $u = Invoke-RestMethod -SkipCertificateCheck -Method Put `
        -Uri "$PB/stacks/${sid}?endpointId=$ENVID" -Headers $PH -ContentType 'application/json' -Body $body -TimeoutSec 300
    "stack updated: $($u.Name) (id $($u.Id))"
} else {
    "creating new standalone stack $STACK_NAME on env $ENVID..."
    $body = @{ name = $STACK_NAME; stackFileContent = $compose; env = @() } | ConvertTo-Json -Depth 6
    $u = Invoke-RestMethod -SkipCertificateCheck -Method Post `
        -Uri "$PB/stacks/create/standalone/string?endpointId=$ENVID" -Headers $PH -ContentType 'application/json' -Body $body -TimeoutSec 300
    "stack created: $($u.Name) (id $($u.Id))"
}

# 5. Wait for healthy container
$f = [uri]::EscapeDataString('{"name":["^/open-decomp-library$"]}')
$ok = $false
$c = $null
foreach ($i in 1..20) {
    Start-Sleep 3
    $c = @(PGet "/endpoints/$ENVID/docker/containers/json?filters=$f") | Select-Object -First 1
    if ($c -and $c.Image -eq $IMAGE -and $c.State -eq 'running' -and $c.Status -match 'healthy' -and $c.Status -notmatch 'unhealthy|starting') {
        $ok = $true
        break
    }
}
"container: image=$($c.Image) state=$($c.State) status=$($c.Status)"
if (-not $ok) { throw "container did not become healthy within 60s" }
$fr = [uri]::EscapeDataString('{"name":["^/open-decomp-library-relay$"]}')
$cr = @(PGet "/endpoints/$ENVID/docker/containers/json?filters=$fr") | Select-Object -First 1
if ($cr) { "relay container: image=$($cr.Image) state=$($cr.State) status=$($cr.Status)" }
$fc = [uri]::EscapeDataString('{"name":["^/open-decomp-library-compiler$"]}')
$cc = @(PGet "/endpoints/$ENVID/docker/containers/json?filters=$fc") | Select-Object -First 1
if ($cc) { "compiler container: image=$($cc.Image) state=$($cc.State) status=$($cc.Status)" }
$fw = [uri]::EscapeDataString('{"name":["^/open-decomp-library-compiler-win$"]}')
$cw = @(PGet "/endpoints/$ENVID/docker/containers/json?filters=$fw") | Select-Object -First 1
if ($cw) { "compiler-win container: image=$($cw.Image) state=$($cw.State) status=$($cw.Status)" }

# 6. Verify live HTTP endpoints & MCP
$hz = Invoke-RestMethod -Uri "$BaseUrl/healthz" -TimeoutSec 15
"healthz: $(($hz | ConvertTo-Json -Compress))"
$homeResp = Invoke-WebRequest -Uri "$BaseUrl/" -TimeoutSec 15
"home: HTTP $($homeResp.StatusCode) ($($homeResp.RawContentLength) bytes)"
$startResp = Invoke-WebRequest -Uri "$BaseUrl/start.md" -TimeoutSec 15
"start.md: HTTP $($startResp.StatusCode) ($($startResp.RawContentLength) bytes)"
$mcpBody = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}'
$mcpResp = Invoke-RestMethod -Method Post -Uri "$BaseUrl/mcp" -ContentType 'application/json' -Body $mcpBody -TimeoutSec 15
"mcp initialize: server=$($mcpResp.result.serverInfo.name) v$($mcpResp.result.serverInfo.version)"
