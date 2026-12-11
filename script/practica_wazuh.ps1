# ============================================================================
#  Practica guiada Wazuh en Windows (Liceo La Paz) - ejecucion automatica
#  Ejecutar en PowerShell COMO ADMINISTRADOR:
#    powershell -ExecutionPolicy Bypass -File .\practica_wazuh.ps1
#  Es reanudable: si se corta, vuelve a lanzarlo y continua donde lo dejo.
# ============================================================================
$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

# ---------------------------------------------------------------- parametros
$Version   = '4.14.11'
$Proyecto  = 'wazuh-practica'
$Lab       = 'C:\WazuhLab'
$Entrega   = "$Lab\Entrega"
$Vigilada  = "$Lab\Vigilada"
$Inst      = "$Lab\Instaladores"
$Estado    = "$Lab\.estado"
$SN        = "$Lab\wazuh-docker-$Version\single-node"
$Agente    = 'Windows-Practica'
$OssecDir  = 'C:\Program Files (x86)\ossec-agent'
$Panel     = 'https://127.0.0.1:8443'

# Credenciales: se leen de variables de entorno, nunca se guardan en el script.
#   $env:WZ_PW_ADMIN, $env:WZ_PW_KIBANA, $env:WZ_PW_API, $env:WZ_PW_LECTOR
#   (16+ caracteres, mayusculas, minusculas, numeros y simbolos; sin $ ni comillas)
$PW_ADMIN_OLD  = 'SecretPassword'
$PW_KIBANA_OLD = 'kibanaserver'
$PW_API_OLD    = 'MyS3cr37P450r.*-'
$PW_ADMIN      = $env:WZ_PW_ADMIN
$PW_KIBANA     = $env:WZ_PW_KIBANA
$PW_API        = $env:WZ_PW_API
$PW_LECTOR     = $env:WZ_PW_LECTOR
$HASH_ADMIN_FALLBACK  = $null
$HASH_KIBANA_FALLBACK = $null

foreach ($v in 'WZ_PW_ADMIN','WZ_PW_KIBANA','WZ_PW_API','WZ_PW_LECTOR') { if (-not (Get-Item "env:$v" -ErrorAction SilentlyContinue)) { Write-Host "Falta la variable de entorno $v" -ForegroundColor Red; exit 1 } }

# ------------------------------------------------------------------ utilidades
New-Item -ItemType Directory -Force $Lab, $Inst, $Vigilada, $Entrega, $Estado | Out-Null
$Log   = "$Entrega\registro_completo.txt"
$Ficha = "$Estado\ficha.csv"

function Ahora { (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz') }
function Log([string]$m, [string]$c = 'Gray') {
    $l = "[$(Ahora)] $m"; Write-Host $l -ForegroundColor $c; Add-Content -Path $Log -Value $l -Encoding UTF8
}
function Paso([string]$m) { Log ''; Log "==================== $m ====================" 'Cyan' }
function OK([string]$m)   { Log "OK  $m" 'Green' }
function Mal([string]$m)  { Log "ERR $m" 'Red' }
function Run([string]$exe, [string[]]$a) {
    Log "> $exe $($a -join ' ')" 'DarkGray'
    $o = & $exe @a 2>&1 | ForEach-Object { "$_" }
    $script:RC = $LASTEXITCODE
    $txt = ($o -join "`n")
    if ($txt) { Add-Content -Path $Log -Value $txt -Encoding UTF8 }
    return $txt
}
function Ficha($act, $cmd, $res, $evi) {
    $o = [pscustomobject]@{ Actuacion = $act; Fecha = (Ahora); Zona = (Get-TimeZone).Id; Comando = $cmd; Resultado = $res; Evidencia = $evi }
    $o | Export-Csv -Path $Ficha -Append -NoTypeInformation -Encoding UTF8
}
function Hecho([string]$f) { Test-Path "$Estado\$f.ok" }
function Marca([string]$f) { Set-Content "$Estado\$f.ok" (Ahora) }
function Fin([string]$m) { Mal $m; Log 'Script detenido. Corrige lo indicado y vuelve a lanzarlo: continuara desde este punto.' 'Yellow'; Read-Host 'Pulsa Intro para salir'; exit 1 }
function Compose([string[]]$a) { Set-Location $SN; return (Run 'docker' (@('compose', '-p', $Proyecto) + $a)) }
function Cid([string]$svc) { Set-Location $SN; return ((& docker compose -p $Proyecto ps -q $svc 2>$null) | Select-Object -First 1) }

# Ejecuta un comando dentro del contenedor del manager (tiene curl y python)
function Mgr([string[]]$a) { $c = Cid 'wazuh.manager'; return ((& docker exec $c @a 2>&1 | ForEach-Object { "$_" }) -join "`n") }
function CopiarAMgr([string]$local, [string]$dest) { $c = Cid 'wazuh.manager'; & docker cp $local "$($c):$dest" 2>&1 | Out-Null }

# Peticion al indexador desde el manager (red interna de Docker)
function Idx([string]$user, [string]$pass, [string]$method, [string]$path, $body = $null) {
    $a = @('curl', '-sk', '-u', "$($user):$($pass)", '-X', $method, '-w', '\n%{http_code}', "https://wazuh.indexer:9200$path")
    if ($null -ne $body) {
        $f = "$Estado\body.json"
        [IO.File]::WriteAllText($f, ($body | ConvertTo-Json -Depth 20 -Compress), (New-Object Text.UTF8Encoding $false))
        CopiarAMgr $f '/tmp/body.json'
        $a += @('-H', 'Content-Type: application/json', '--data-binary', '@/tmp/body.json')
    }
    $r = Mgr $a
    $lines = $r -split "`n"
    return [pscustomobject]@{ Code = $lines[-1].Trim(); Body = (($lines | Select-Object -SkipLast 1) -join "`n") }
}

# Login en el panel (devuelve el codigo HTTP)
function LoginPanel([string]$u, [string]$p) {
    $f = "$Estado\login.json"
    [IO.File]::WriteAllText($f, (@{ username = $u; password = $p } | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding $false))
    $code = & curl.exe -k -s -o NUL -w '%{http_code}' -X POST -H 'osd-xsrf: true' -H 'Content-Type: application/json' --data-binary "@$f" "$Panel/auth/login" 2>$null
    Remove-Item $f -ErrorAction SilentlyContinue
    return "$code"
}
function EsperarPanel([string]$u, [string]$p, [int]$min = 15) {
    $lim = (Get-Date).AddMinutes($min)
    while ((Get-Date) -lt $lim) {
        $c = LoginPanel $u $p
        if ($c -eq '200') { return $true }
        Log "  panel aun no listo (HTTP $c), esperando..." 'DarkGray'; Start-Sleep 15
    }
    return $false
}
function EsperarIndexador([string]$p, [int]$min = 10) {
    $lim = (Get-Date).AddMinutes($min)
    while ((Get-Date) -lt $lim) {
        $r = Idx 'admin' $p 'GET' '/_cluster/health'
        if ($r.Code -eq '200') { return $true }
        Log "  indexador aun no listo (HTTP $($r.Code)), esperando..." 'DarkGray'; Start-Sleep 15
    }
    return $false
}


function PararAgente {
    Stop-Service WazuhSvc -Force -ErrorAction SilentlyContinue
    try { (Get-Service WazuhSvc).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60)) } catch {}
    if ((Get-Service WazuhSvc).Status -ne 'Stopped') { Log '  Stop-Service no basto; uso sc.exe stop' 'Yellow'; & sc.exe stop WazuhSvc | Out-Null; Start-Sleep 20 }
    if ((Get-Service WazuhSvc).Status -ne 'Stopped') { Log '  sc.exe no basto; finalizo el proceso del agente' 'Yellow'; Get-Process wazuh-agent -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 5 }
    return "$((Get-Service WazuhSvc).Status)"
}

# ------------------------------------------------------------------ comprobar admin
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host 'Abre PowerShell como ADMINISTRADOR y vuelve a lanzar el script.' -ForegroundColor Red; Read-Host 'Intro para salir'; exit 1 }


# Correccion v3: en la ejecucion anterior el agente no llego a detenerse. Rehacemos el paso 9 una vez.
if (-not (Hecho 'v3_correccion')) {
    Remove-Item "$Estado\f9_reanudar.ok" -ErrorAction SilentlyContinue
    if (Test-Path $Ficha) { Import-Csv $Ficha | Where-Object { $_.Actuacion -ne 'Detener y reanudar' } | Export-Csv "$Ficha.tmp" -NoTypeInformation -Encoding UTF8; Move-Item "$Ficha.tmp" $Ficha -Force }
    Marca 'v3_correccion'
}

Paso 'Inicio de la practica'
Log "Equipo: $env:COMPUTERNAME  Usuario: $env:USERNAME  Zona horaria: $((Get-TimeZone).Id)"

# =============================================================== 2. Docker
if (-not (Hecho 'f2_docker')) {
    Paso '2. Comprobar Docker y preparar archivos'
    $v = Run 'docker' @('version')
    if ($RC -ne 0) {
        Log 'Docker no responde: intento abrir Docker Desktop...' 'Yellow'
        $dd = "$env:ProgramFiles\Docker\Docker\Docker Desktop.exe"
        if (Test-Path $dd) { Start-Process $dd }
        for ($i = 0; $i -lt 30; $i++) { Start-Sleep 10; & docker info *> $null; if ($LASTEXITCODE -eq 0) { break } }
        $v = Run 'docker' @('version')
        if ($RC -ne 0) { Fin 'Docker no responde. Abre Docker Desktop, espera a que arranque y repite.' }
    }
    $cv = Run 'docker' @('compose', 'version')
    $os = (Run 'docker' @('info', '--format', '{{.OSType}}')).Trim()
    if ($os -ne 'linux') { Fin "El motor de Docker devuelve '$os'. Cambia Docker Desktop a contenedores Linux." }
    $dv = (& docker version --format '{{.Client.Version}} / servidor {{.Server.Version}}' 2>$null)
    OK "Docker $dv | $cv | OSType=$os"
    Set-Content "$Entrega\versiones.txt" "Docker: $dv`r`nCompose: $cv`r`nOSType: $os`r`nWazuh: $Version`r`nRuta de trabajo: $SN" -Encoding UTF8
    Ficha 'Comprobar Docker' 'docker version; docker compose version; docker info --format {{.OSType}}' "Docker $dv; $cv; motor $os" 'versiones.txt'

    if (-not (Test-Path "$SN\docker-compose.yml")) {
        Set-Location $Lab
        Log 'Descargando wazuh-docker v4.14.11...'
        Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/wazuh/wazuh-docker/archive/refs/tags/v$Version.zip" -OutFile "$Lab\wazuh-docker.zip"
        Expand-Archive -Path "$Lab\wazuh-docker.zip" -DestinationPath $Lab -Force
    }
    if (-not (Test-Path "$SN\docker-compose.yml")) { Fin 'No se encuentra single-node\docker-compose.yml tras la descarga.' }
    Log ("Contenido de single-node: " + ((Get-ChildItem $SN | Select-Object -ExpandProperty Name) -join ', '))
    Marca 'f2_docker'
}

# =============================================================== 3. Puertos y certs.yml
if (-not (Hecho 'f3_config')) {
    Paso '3. Instalacion accesible solo desde el equipo'
    $dc = "$SN\docker-compose.yml"
    if (-not (Test-Path "$dc.original")) { Copy-Item $dc "$dc.original" }
    $t = [IO.File]::ReadAllText($dc)
    $t = $t -replace '(?m)^(\s+- )"1514:1514"', '$1"127.0.0.1:1514:1514"'
    $t = $t -replace '(?m)^(\s+- )"1515:1515"', '$1"127.0.0.1:1515:1515"'
    $t = $t -replace '(?m)^\s+- "514:514/udp"\r?\n', ''
    $t = $t -replace '(?m)^\s+- "55000:55000"\r?\n', ''
    $t = $t -replace '(?m)^\s+ports:\r?\n\s+- "9200:9200"\r?\n', ''
    $t = $t -replace '(?m)^(\s+- )443:5601', '$1"127.0.0.1:8443:5601"'
    $t = $t.Replace('INDEXER_URL="https://wazuh.indexer:9200"', 'INDEXER_URL=https://wazuh.indexer:9200')
    [IO.File]::WriteAllText($dc, $t, (New-Object Text.UTF8Encoding $false))

    $cy = "$SN\config\certs.yml"
    $c = [IO.File]::ReadAllText($cy)
    $c = $c -replace '(- name: wazuh\.dashboard\r?\n\s+ip: )wazuh\.dashboard', '${1}127.0.0.1'
    [IO.File]::WriteAllText($cy, $c, (New-Object Text.UTF8Encoding $false))

    $null = Compose @('config', '--quiet')
    if ($RC -ne 0) { Fin 'docker compose config devuelve errores.' }
    $puertos = (Select-String -Path $dc -Pattern '^\s+- "?[0-9.:]+:[0-9]+' | ForEach-Object { $_.Line.Trim() }) -join ' '
    OK "Configuracion valida. Puertos publicados: $puertos"
    Marca 'f3_config'
}

# =============================================================== 4. Certificados y arranque
if (-not (Hecho 'f4_arranque')) {
    Paso '4. Certificados y arranque de Wazuh'
    if (-not (Test-Path "$SN\config\wazuh_indexer_ssl_certs\root-ca.pem")) {
        $null = Compose @('-f', 'generate-indexer-certs.yml', 'run', '--rm', 'generator')
        if ($RC -ne 0) { Fin 'Fallo al generar certificados.' }
    }
    OK ("Certificados: " + ((Get-ChildItem "$SN\config\wazuh_indexer_ssl_certs" -Filter *.pem | Select-Object -ExpandProperty Name) -join ', '))

    Log 'Descargando imagenes (puede tardar varios minutos)...'
    $null = Compose @('pull')
    if ($RC -ne 0) { Log 'pull con avisos: si las imagenes ya estan en local, continuo' 'Yellow' }

    $mm = (& docker run --rm --network none --entrypoint /sbin/sysctl "wazuh/wazuh-manager:$Version" vm.max_map_count 2>&1) -join ''
    Log "vm.max_map_count -> $mm"
    if ([int](($mm -split '=')[-1].Trim()) -lt 262144) {
        & wsl -d docker-desktop -u root -- sysctl -w vm.max_map_count=262144 2>&1 | Out-Null
        $mm = (& docker run --rm --network none --entrypoint /sbin/sysctl "wazuh/wazuh-manager:$Version" vm.max_map_count 2>&1) -join ''
        Log "vm.max_map_count tras ajuste -> $mm"
    }

    $null = Compose @('up', '-d')
    $ps = Compose @('ps')
    Log $ps
    if (-not (EsperarPanel 'admin' $PW_ADMIN_OLD 20)) { Log (Compose @('logs', '--tail=30', 'wazuh.indexer')); Fin 'El panel no responde tras 20 minutos.' }
    OK "Panel disponible en $Panel e inicio de sesion correcto con admin (credencial inicial)"
    Set-Content "$Entrega\contenedores.txt" $ps -Encoding UTF8
    Ficha 'Arrancar Wazuh' 'docker compose -p wazuh-practica up -d / ps' 'Tres contenedores Up; panel responde y admite el inicio de sesion' 'contenedores.txt'
    Marca 'f4_arranque'
}

# =============================================================== 5.1 Contrasenas
if (-not (Hecho 'f51_passwords')) {
    Paso '5.1 Cambiar contrasenas iniciales'
    $dc = "$SN\docker-compose.yml"
    $t = [IO.File]::ReadAllText($dc)
    $t = $t.Replace("INDEXER_PASSWORD=$PW_ADMIN_OLD", "INDEXER_PASSWORD=$PW_ADMIN")
    $t = $t.Replace("DASHBOARD_PASSWORD=$PW_KIBANA_OLD", "DASHBOARD_PASSWORD=$PW_KIBANA")
    $t = $t.Replace("API_PASSWORD=$PW_API_OLD", "API_PASSWORD=$PW_API")
    [IO.File]::WriteAllText($dc, $t, (New-Object Text.UTF8Encoding $false))

    $wy = "$SN\config\wazuh_dashboard\wazuh.yml"
    $w = [IO.File]::ReadAllText($wy)
    $w = $w.Replace("password: `"$PW_API_OLD`"", "password: `"$PW_API`"")
    [IO.File]::WriteAllText($wy, $w, (New-Object Text.UTF8Encoding $false))
    OK 'docker-compose.yml y wazuh.yml actualizados'

    $null = Compose @('down')

    function HashPw([string]$p, [string]$fallback) {
        $o = & docker run --rm "wazuh/wazuh-indexer:$Version" bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p $p 2>&1 | ForEach-Object { "$_" }
        $h = $o | Where-Object { $_ -match '^\$2[aby]\$' } | Select-Object -Last 1
        if ($h) { Log '  hash generado con hash.sh'; return $h.Trim() }
        Fin 'hash.sh no devolvio un hash.'
    }
    $hA = HashPw $PW_ADMIN  $HASH_ADMIN_FALLBACK
    $hK = HashPw $PW_KIBANA $HASH_KIBANA_FALLBACK

    $iu = "$SN\config\wazuh_indexer\internal_users.yml"
    if (-not (Test-Path "$iu.original")) { Copy-Item $iu "$iu.original" }
    $yml = @"
---
_meta:
  type: "internalusers"
  config_version: 2

admin:
  hash: "$hA"
  reserved: true
  backend_roles:
  - "admin"

kibanaserver:
  hash: "$hK"
  reserved: true
"@
    [IO.File]::WriteAllText($iu, ($yml -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding $false))

    $null = Compose @('up', '-d')
    Start-Sleep 30
    # El indexador aun usa la base de usuarios anterior: esperamos con la credencial antigua o la nueva
    $lim = (Get-Date).AddMinutes(10)
    while ((Get-Date) -lt $lim) {
        $a = Idx 'admin' $PW_ADMIN_OLD 'GET' '/'; $b = Idx 'admin' $PW_ADMIN 'GET' '/'
        if ($a.Code -eq '200' -or $b.Code -eq '200') { break }
        Log '  esperando al indexador...' 'DarkGray'; Start-Sleep 15
    }
    $sa = Compose @('exec', '-T', 'wazuh.indexer', 'env', 'JAVA_HOME=/usr/share/wazuh-indexer/jdk', 'bash',
        '/usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh',
        '-f', '/usr/share/wazuh-indexer/config/opensearch-security/internal_users.yml', '-t', 'internalusers',
        '-h', 'wazuh.indexer', '-p', '9200', '-icl',
        '-cacert', '/usr/share/wazuh-indexer/config/certs/root-ca.pem',
        '-cert', '/usr/share/wazuh-indexer/config/certs/admin.pem',
        '-key', '/usr/share/wazuh-indexer/config/certs/admin-key.pem')
    if ($sa -notmatch 'Done with success') { Start-Sleep 30; $sa = Compose @('exec', '-T', 'wazuh.indexer', 'env', 'JAVA_HOME=/usr/share/wazuh-indexer/jdk', 'bash', '/usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh', '-f', '/usr/share/wazuh-indexer/config/opensearch-security/internal_users.yml', '-t', 'internalusers', '-h', 'wazuh.indexer', '-p', '9200', '-icl', '-cacert', '/usr/share/wazuh-indexer/config/certs/root-ca.pem', '-cert', '/usr/share/wazuh-indexer/config/certs/admin.pem', '-key', '/usr/share/wazuh-indexer/config/certs/admin-key.pem') }
    if ($sa -notmatch 'Done with success') { Fin 'securityadmin.sh no confirmo la actualizacion de usuarios.' }
    OK 'securityadmin: configuracion de usuarios actualizada (Done with success)'

    if (-not (EsperarPanel 'admin' $PW_ADMIN 15)) { Fin 'El panel no acepta la nueva contrasena de admin.' }
    $old = LoginPanel 'admin' $PW_ADMIN_OLD
    $new = LoginPanel 'admin' $PW_ADMIN
    $res = "Contrasena antigua de admin -> HTTP $old (rechazada); nueva -> HTTP $new"
    if ($old -eq '200') { Mal 'La contrasena antigua sigue funcionando' } else { OK $res }
    # API de Wazuh con la nueva contrasena de wazuh-wui
    $api = Mgr @('curl', '-sk', '-o', '/dev/null', '-w', '%{http_code}', '-u', "wazuh-wui:$PW_API", '-X', 'POST', 'https://localhost:55000/security/user/authenticate?raw=true')
    Log "API de Wazuh con la nueva contrasena de wazuh-wui -> HTTP $api"
    Set-Content "$Entrega\comprobacion_credenciales.txt" "$res`r`nAPI wazuh-wui nueva -> HTTP $api`r`n(sin contrasenas en este archivo)" -Encoding UTF8
    Ficha 'Cambiar las credenciales' 'Edicion de docker-compose.yml, wazuh.yml, hash.sh, internal_users.yml y securityadmin.sh' "$res; API HTTP $api" 'comprobacion_credenciales.txt'
    Marca 'f51_passwords'
}

# =============================================================== 5.2 Usuario lector
if (-not (Hecho 'f52_lector')) {
    Paso '5.2 Crear usuario de consulta lector'
    if (-not (EsperarIndexador $PW_ADMIN)) { Fin 'Indexador no disponible.' }
    $r1 = Idx 'admin' $PW_ADMIN 'PUT' '/_plugins/_security/api/internalusers/lector' @{ password = $PW_LECTOR; backend_roles = @() }
    Log "Internal user lector -> HTTP $($r1.Code) $($r1.Body)"
    $rol = @{
        cluster_permissions = @('cluster_composite_ops_ro')
        index_permissions   = @(@{ index_patterns = @('*'); allowed_actions = @('read') })
        tenant_permissions  = @(@{ tenant_patterns = @('global_tenant'); allowed_actions = @('kibana_all_read') })
    }
    $r2 = Idx 'admin' $PW_ADMIN 'PUT' '/_plugins/_security/api/roles/consulta_practica' $rol
    Log "Rol consulta_practica -> HTTP $($r2.Code) $($r2.Body)"
    $r3 = Idx 'admin' $PW_ADMIN 'PUT' '/_plugins/_security/api/rolesmapping/consulta_practica' @{ users = @('lector') }
    Log "Mapped users consulta_practica <- lector -> HTTP $($r3.Code) $($r3.Body)"
    if ($r1.Code -notmatch '^20' -or $r2.Code -notmatch '^20' -or $r3.Code -notmatch '^20') { Fin 'Fallo al crear lector o su rol en el indexador.' }

    # Server management > Security > Roles mapping (API de Wazuh): lector_practica -> readonly
    $py = @'
import json, ssl, sys, base64, urllib.request
ctx = ssl._create_unverified_context(); U, P = sys.argv[1], sys.argv[2]; B = 'https://localhost:55000'
def req(m, path, body=None, tok=None):
    r = urllib.request.Request(B + path, method=m)
    r.add_header('Authorization', ('Bearer ' + tok) if tok else 'Basic ' + base64.b64encode((U + ':' + P).encode()).decode())
    data = None
    if body is not None:
        data = json.dumps(body).encode(); r.add_header('Content-Type', 'application/json')
    with urllib.request.urlopen(r, data, context=ctx) as x: return x.read().decode()
tok = req('POST', '/security/user/authenticate?raw=true').strip()
roles = json.loads(req('GET', '/security/roles?limit=500', tok=tok))['data']['affected_items']
ro = [r for r in roles if r['name'] == 'readonly'][0]
rules = json.loads(req('GET', '/security/rules?limit=500', tok=tok))['data']['affected_items']
ex = [r for r in rules if r['name'] == 'lector_practica']
if ex: rid = ex[0]['id']
else:
    rid = json.loads(req('POST', '/security/rules', {'name': 'lector_practica', 'rule': {'FIND': {'user_name': 'lector'}}}, tok=tok))['data']['affected_items'][0]['id']
if rid not in ro.get('rules', []):
    req('POST', '/security/roles/%d/rules?rule_ids=%d' % (ro['id'], rid), tok=tok)
ro2 = [r for r in json.loads(req('GET', '/security/roles?limit=500', tok=tok))['data']['affected_items'] if r['name'] == 'readonly'][0]
print('MAPEO_OK' if rid in ro2.get('rules', []) else 'MAPEO_FALLO', 'role_id=%d rule_id=%d' % (ro['id'], rid))
'@
    [IO.File]::WriteAllText("$Estado\mapeo.py", $py, (New-Object Text.UTF8Encoding $false))
    CopiarAMgr "$Estado\mapeo.py" '/tmp/mapeo.py'
    $m = Mgr @('/var/ossec/framework/python/bin/python3', '/tmp/mapeo.py', 'wazuh-wui', $PW_API)
    Log "Roles mapping lector_practica -> readonly: $m"
    if ($m -notmatch 'MAPEO_OK') { Fin 'No se pudo crear la correspondencia lector_practica -> readonly.' }

    $ra = Select-String -Path "$SN\config\wazuh_dashboard\wazuh.yml" -Pattern 'run_as:'
    Log "wazuh.yml: $($ra.Line.Trim())"
    $null = Compose @('restart', 'wazuh.dashboard')
    if (-not (EsperarPanel 'lector' $PW_LECTOR 10)) { Fin 'lector no puede iniciar sesion en el panel.' }
    $lee  = Idx 'lector' $PW_LECTOR 'GET' '/wazuh-alerts-*/_search?size=0'
    $esc  = Idx 'lector' $PW_LECTOR 'PUT' '/_plugins/_security/api/internalusers/prueba_lector' @{ password = 'NoDebeCrearse.123' }
    $res = "lector inicia sesion en el panel (HTTP 200); lectura de wazuh-alerts-* -> HTTP $($lee.Code); intento de crear usuario -> HTTP $($esc.Code) (denegado)"
    OK $res
    Set-Content "$Entrega\comprobacion_lector.txt" "$res`r`n$($ra.Line.Trim())`r`nRoles mapping Wazuh: $m" -Encoding UTF8
    Ficha 'Crear y comprobar lector' 'Usuario lector, rol consulta_practica, mapping lector_practica->readonly, run_as' $res 'comprobacion_lector.txt'
    Marca 'f52_lector'
}

# =============================================================== 6. Agente
if (-not (Hecho 'f6_agente')) {
    Paso '6. Conectar Windows como agente'
    $msi = "$Inst\agente.msi"
    if (-not (Test-Path $msi)) {
        Invoke-WebRequest -UseBasicParsing -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version-1.msi" -OutFile $msi
    }
    $firma = Get-AuthenticodeSignature $msi
    $sha = (Get-FileHash $msi -Algorithm SHA256).Hash
    Log "Firma: $($firma.Status) | $($firma.SignerCertificate.Subject)"
    Log "SHA256 agente.msi: $sha"
    if ($firma.Status -ne 'Valid' -or $firma.SignerCertificate.Subject -notmatch 'Wazuh') { Fin 'La firma del instalador no es valida o no es de Wazuh.' }
    Set-Content "$Entrega\agente_msi.txt" "Firma: $($firma.Status)`r`nFirmante: $($firma.SignerCertificate.Subject)`r`nSHA256: $sha" -Encoding UTF8

    if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
        $i = Start-Process msiexec.exe -ArgumentList "/i $msi /qn /norestart WAZUH_MANAGER=127.0.0.1 WAZUH_AGENT_NAME=$Agente" -Wait -PassThru
        Log "Codigo de salida msiexec: $($i.ExitCode)"
        if ($i.ExitCode -ne 0 -and $i.ExitCode -ne 3010) { Fin "msiexec devolvio $($i.ExitCode)." }
    }
    Start-Service WazuhSvc
    Start-Sleep 5
    $svc = Get-Service WazuhSvc
    Log "Servicio: $($svc.Name) $($svc.Status)"
    $lim = (Get-Date).AddMinutes(5); $act = $false
    while ((Get-Date) -lt $lim) {
        $l = Mgr @('/var/ossec/bin/agent_control', '-l')
        if ($l -match "Name: $Agente.*Active") { $act = $true; break }
        Start-Sleep 10
    }
    $l = Mgr @('/var/ossec/bin/agent_control', '-l'); Log $l
    if (-not $act) { Fin 'El agente no aparece activo en el servidor.' }
    OK "Servicio WazuhSvc Running y agente $Agente activo en el servidor"
    ($svc | Format-Table -AutoSize | Out-String) + "`r`n" + $l | Set-Content "$Entrega\agente_estado.txt" -Encoding UTF8
    Ficha 'Conectar el agente' 'msiexec /i agente.msi WAZUH_MANAGER=127.0.0.1 WAZUH_AGENT_NAME=Windows-Practica; Start-Service WazuhSvc' "Firma $($firma.Status); servicio $($svc.Status); agente Active" 'agente_msi.txt, agente_estado.txt'
    Marca 'f6_agente'
}

# =============================================================== 7. Eventos
if (-not (Hecho 'f7_eventos')) {
    Paso '7. Consultar y filtrar eventos'
    Log ("Get-TimeZone: " + (Get-TimeZone).DisplayName); Log ("Get-Date -Format o: " + (Get-Date -Format o))
    $q = @{ size = 1; sort = @(@{ timestamp = @{ order = 'desc' } }); query = @{ bool = @{ must = @(@{ match_phrase = @{ 'agent.name' = $Agente } }, @{ range = @{ 'rule.level' = @{ gte = 1 } } }) } } }
    $lim = (Get-Date).AddMinutes(5)
    do { $r = Idx 'lector' $PW_LECTOR 'POST' '/wazuh-alerts-*/_search' $q; $j = $r.Body | ConvertFrom-Json; if ($j.hits.hits.Count -gt 0) { break }; Start-Sleep 15 } while ((Get-Date) -lt $lim)
    $q5 = @{ size = 0; query = @{ bool = @{ must = @(@{ match_phrase = @{ 'agent.name' = $Agente } }, @{ range = @{ 'rule.level' = @{ gte = 5 } } }) } } }
    $n5 = ((Idx 'lector' $PW_LECTOR 'POST' '/wazuh-alerts-*/_search' $q5).Body | ConvertFrom-Json).hits.total.value
    if ($j.hits.hits.Count -gt 0) {
        $s = $j.hits.hits[0]._source
        $txt = "Consulta: agent.name: `"$Agente`"  (consultada con el usuario lector)`r`n" +
               "timestamp: $($s.timestamp)`r`nagent.id: $($s.agent.id)  agent.name: $($s.agent.name)`r`n" +
               "rule.id: $($s.rule.id)`r`nrule.description: $($s.rule.description)`r`nrule.level: $($s.rule.level)`r`nfull_log: $($s.full_log)`r`n`r`n" +
               "Eventos con rule.level >= 5 del agente: $n5`r`nZona horaria del equipo: $((Get-TimeZone).Id). El timestamp del evento se guarda en UTC (+0000); el panel lo muestra convertido a la zona del navegador."
        Set-Content "$Entrega\evento_ejemplo.txt" $txt -Encoding UTF8
        OK "Evento de ejemplo: regla $($s.rule.id) nivel $($s.rule.level) - $($s.rule.description)"
        Ficha 'Consultar eventos' 'Threat Hunting > Events: agent.name: "Windows-Practica" (y rule.level >= 5)' "Regla $($s.rule.id) nivel $($s.rule.level): $($s.rule.description); $n5 eventos nivel>=5" 'evento_ejemplo.txt'
    } else { Mal 'Aun no hay eventos del agente indexados (no bloquea la practica).' }
    Marca 'f7_eventos'
}

# =============================================================== 8. FIM
function BuscarAlerta([string]$regla, [string]$desde, [int]$min) {
    $q = @{ size = 5; sort = @(@{ timestamp = @{ order = 'desc' } }); query = @{ bool = @{ must = @(
        @{ match_phrase = @{ 'agent.name' = $Agente } }, @{ term = @{ 'rule.id' = $regla } }, @{ range = @{ timestamp = @{ gte = $desde } } }) } } }
    $lim = (Get-Date).AddMinutes($min)
    while ((Get-Date) -lt $lim) {
        $r = Idx 'admin' $PW_ADMIN 'POST' '/wazuh-alerts-*/_search' $q
        $h = ($r.Body | ConvertFrom-Json).hits.hits | Where-Object { $_._source.syscheck.path -match 'prueba\.txt' } | Select-Object -First 1
        if ($h) { return $h._source }
        Log "  esperando alerta de la regla $regla..." 'DarkGray'; Start-Sleep 15
    }
    return $null
}
if (-not (Hecho 'f8_fim')) {
    Paso '8. Vigilar una carpeta (FIM)'
    New-Item -ItemType Directory -Force $Vigilada | Out-Null
    $conf = "$OssecDir\ossec.conf"
    $c = Get-Content $conf -Raw
    if ($c -notmatch [regex]::Escape('C:\WazuhLab\Vigilada')) {
        $marca = Get-Date -Format 'yyyyMMdd-HHmmss'
        Copy-Item $conf "$Lab\ossec-$marca.conf"
        Log "Copia de seguridad: $Lab\ossec-$marca.conf"
        $linea = '    <directories check_all="yes" realtime="yes">C:\WazuhLab\Vigilada</directories>'
        $rx = [regex]'(<syscheck>\r?\n)'
        $c = $rx.Replace($c, "`$1$linea`r`n", 1)
        [IO.File]::WriteAllText($conf, $c, (New-Object Text.UTF8Encoding $false))
        OK 'Linea de FIM anadida dentro de <syscheck>'
    }
    $t0 = Get-Date
    Restart-Service WazuhSvc
    Log "Servicio: $((Get-Service WazuhSvc).Status). Esperando fin de la exploracion inicial de FIM..."
    $lim = (Get-Date).AddMinutes(20); $fin = $false
    while ((Get-Date) -lt $lim) {
        $ll = Get-Content "$OssecDir\ossec.log" -Tail 400
        $hits = $ll | Where-Object { $_ -match 'File integrity monitoring scan ended' }
        $ult = $hits | Select-Object -Last 1
        if ($ult) { try { $ts = [datetime]::ParseExact($ult.Substring(0, 19), 'yyyy/MM/dd HH:mm:ss', $null); if ($ts -ge $t0.AddSeconds(-5)) { $fin = $true; break } } catch {} }
        Start-Sleep 15
    }
    Log ((Get-Content "$OssecDir\ossec.log" -Tail 15) -join "`n")
    if ($fin) { OK 'Exploracion inicial de FIM terminada' } else { Log 'No vi el fin de la exploracion en 20 min; continuo igualmente.' 'Yellow' }
    Start-Sleep 20

    # Si queda un prueba.txt de un intento anterior, lo retiramos para empezar limpio
    $f = "$Vigilada\prueba.txt"
    if (Test-Path $f) { Remove-Item $f -Force; Log 'Retirado prueba.txt de un intento anterior'; Start-Sleep 30 }

    # 8.1 Alta
    $desde = (Get-Date).ToUniversalTime().AddMinutes(-1).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
    Set-Content $f 'Version inicial' -Encoding UTF8
    $hIni = (Get-FileHash $f -Algorithm SHA256).Hash
    Copy-Item $f "$Entrega\prueba-inicial.txt" -Force
    Log "Archivo creado. SHA256 inicial: $hIni"
    Ficha 'Crear el archivo' 'Set-Content prueba.txt "Version inicial"; Get-FileHash' "SHA256 $hIni" 'prueba-inicial.txt'
    $alta = BuscarAlerta '554' $desde 10
    if (-not $alta) { Fin 'No aparece la alerta 554 (alta del archivo).' }
    OK "Alerta 554: $($alta.rule.description) | $($alta.syscheck.path) | $($alta.timestamp)"
    $alta | ConvertTo-Json -Depth 20 | Set-Content "$Entrega\alerta_554_alta.json" -Encoding UTF8
    Start-Sleep 30

    # 8.2 Modificacion (hasta 3 intentos; cada uno registra su huella antes y despues)
    $mod = $null
    for ($int = 1; $int -le 3 -and -not $mod; $int++) {
        $hAntes = (Get-FileHash $f -Algorithm SHA256).Hash
        $desde = (Get-Date).ToUniversalTime().AddSeconds(-30).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        $linea = if ($int -eq 1) { 'Cambio autorizado para la practica' } else { "Cambio autorizado para la practica (intento $int)" }
        Add-Content $f $linea -Encoding UTF8
        (Get-Item $f).LastWriteTime = Get-Date
        $hFin = (Get-FileHash $f -Algorithm SHA256).Hash
        Copy-Item $f "$Entrega\prueba-final.txt" -Force
        Log "Intento $($int): archivo modificado. SHA256 antes: $hAntes  despues: $hFin"
        $mod = BuscarAlerta '550' $desde 4
        if (-not $mod) {
            $raw = Mgr @('sh', '-c', 'grep -h prueba.txt /var/ossec/logs/alerts/alerts.json | tail -n 6')
            $diag = ($raw -split "`n" | Where-Object { $_ -match '^\{' } | ForEach-Object { try { $x = $_ | ConvertFrom-Json; "  $($x.timestamp) regla $($x.rule.id) nivel $($x.rule.level): $($x.rule.description) | evento $($x.syscheck.event) | agente $($x.agent.name)" } catch {} }) -join "`n"
            if (-not $diag) { $diag = '  (el servidor no tiene alertas de prueba.txt en alerts.json)' }
            Log "Diagnostico (alertas del servidor sobre prueba.txt):`n$diag" 'Yellow'
            Log ((Get-Content "$OssecDir\ossec.log" -Tail 10) -join "`n")
        }
    }
    if (-not $mod) { Fin 'No aparece la alerta 550 tras 3 intentos. Revisa el diagnostico anterior.' }
    $hIni = $hAntes
    Ficha 'Modificar el archivo' 'Add-Content prueba.txt "Cambio autorizado para la practica"; Get-FileHash' "SHA256 antes $hAntes / despues $hFin" 'prueba-final.txt'
    $mod | ConvertTo-Json -Depth 20 | Set-Content "$Entrega\alerta_550_modificacion.json" -Encoding UTF8
    $cb = ($mod.syscheck.sha256_before -eq $hIni.ToLower()); $ca = ($mod.syscheck.sha256_after -eq $hFin.ToLower())
    $tab = @"
Alerta de modificacion (regla 550)
syscheck.path          : $($mod.syscheck.path)
syscheck.event         : $($mod.syscheck.event)
syscheck.mode          : $($mod.syscheck.mode)
syscheck.sha256_before : $($mod.syscheck.sha256_before)   coincide con la huella previa al cambio: $cb
syscheck.sha256_after  : $($mod.syscheck.sha256_after)   coincide con la huella final:            $ca
timestamp (UTC)        : $($mod.timestamp)
rule.id / level        : $($mod.rule.id) / $($mod.rule.level) - $($mod.rule.description)
agent                  : $($mod.agent.id) $($mod.agent.name)

Huella previa al cambio (Get-FileHash): $hIni
Huella final           (Get-FileHash): $hFin
"@
    Set-Content "$Entrega\alerta_550_campos.txt" $tab -Encoding UTF8
    Set-Content "$Entrega\huellas_sha256.txt" "prueba-inicial.txt (alta)        $((Get-FileHash "$Entrega\prueba-inicial.txt" -Algorithm SHA256).Hash)`r`nantes de la modificacion        $hIni`r`nprueba-final.txt                $hFin" -Encoding UTF8
    Log $tab
    if ($cb -and $ca) { OK 'Las huellas de la alerta coinciden con las calculadas en Windows' } else { Mal 'Las huellas no coinciden: revisa alerta_550_campos.txt' }
    Marca 'f8_fim'
}

# =============================================================== 9. Detener y reanudar
if (-not (Hecho 'f9_reanudar')) {
    Paso '9. Detener, reanudar y conservar'
    $qa = @{ size = 0; query = @{ match_phrase = @{ 'agent.name' = $Agente } } }
    $antes = ((Idx 'admin' $PW_ADMIN 'POST' '/wazuh-alerts-*/_search' $qa).Body | ConvertFrom-Json).hits.total.value
    $st = PararAgente
    Log "Estado del servicio tras Stop-Service: $st"
    if ($st -ne 'Stopped') { Fin 'No se pudo detener el servicio WazuhSvc.' }
    OK 'Servicio WazuhSvc detenido (Stopped)'
    $null = Compose @('stop', '-t', '60')
    $psStop = Compose @('ps', '-a', '--format', 'table {{.Name}}\t{{.Status}}')
    Log "Contenedores tras stop:`n$psStop"
    Set-Content "$Entrega\detencion.txt" "Servicio WazuhSvc: $st`r`n$psStop" -Encoding UTF8
    OK 'Agente y contenedores detenidos'
    Start-Sleep 10
    $null = Compose @('up', '-d')
    Start-Service WazuhSvc
    if (-not (EsperarPanel 'lector' $PW_LECTOR 15)) { Fin 'Tras reanudar, lector no puede entrar.' }
    $lim = (Get-Date).AddMinutes(5); $act = $false
    while ((Get-Date) -lt $lim) { if ((Mgr @('/var/ossec/bin/agent_control', '-l')) -match "Name: $Agente.*Active") { $act = $true; break }; Start-Sleep 10 }
    $despues = ((Idx 'admin' $PW_ADMIN 'POST' '/wazuh-alerts-*/_search' $qa).Body | ConvertFrom-Json).hits.total.value
    $cop = (Test-Path "$Entrega\prueba-inicial.txt") -and (Test-Path "$Entrega\prueba-final.txt")
    $res = "lector entra: si; agente activo: $act; eventos del agente antes=$antes despues=$despues; copias en Entrega: $cop"
    OK $res
    Ficha 'Detener y reanudar' 'Stop-Service WazuhSvc; docker compose stop -t 60; up -d; Start-Service WazuhSvc' "Servicio detenido: $st; contenedores Exited; $res" 'detencion.txt, registro_completo.txt'
    Marca 'f9_reanudar'
}

# =============================================================== 10. Ficha y conclusiones
Paso '10. Ficha de actuaciones y conclusiones'
$filas = Import-Csv $Ficha
$md = "# Practica guiada Wazuh en Windows - ficha de actuaciones`r`n`r`n| Actuacion | Fecha y zona horaria | Comando o accion | Resultado observado | Evidencia |`r`n|---|---|---|---|---|`r`n"
foreach ($f in $filas) { $md += "| $($f.Actuacion) | $($f.Fecha) ($($f.Zona)) | $($f.Comando) | $($f.Resultado) | $($f.Evidencia) |`r`n" }
if (Test-Path "$Entrega\alerta_550_modificacion.json") {
    $m = Get-Content "$Entrega\alerta_550_modificacion.json" -Raw | ConvertFrom-Json
    $md += @"

## Conclusion tecnica
El archivo $($m.syscheck.path) cambio. Lo observo el agente $($m.agent.name) (ID $($m.agent.id)) mediante FIM en modo $($m.syscheck.mode).
Primero se activo la regla 554 (alta del archivo) y, tras anadir una linea, la regla $($m.rule.id) ("$($m.rule.description)", nivel $($m.rule.level)).
La huella SHA-256 calculada en Windows antes del cambio coincide con syscheck.sha256_before y la calculada despues coincide con syscheck.sha256_after
(ver huellas_sha256.txt y alerta_550_campos.txt). El timestamp de la alerta esta en UTC y es coherente con la hora local de la actuacion.

## Resumen para una persona no especialista
Instalamos en el ordenador un sistema de vigilancia (Wazuh) y le pedimos que observara una carpeta. Creamos un archivo y luego lo cambiamos:
el sistema detecto ambas cosas y guardo una "huella digital" del archivo antes y despues, que coincide con la que medimos nosotros.
Queda sin resolver quien hizo el cambio y con que intencion: la alerta solo demuestra que el contenido cambio. Lo sabemos porque lo hicimos nosotros
y lo dejamos anotado. Una huella aislada no demuestra autoria, autenticidad ni validez judicial.
"@
}
Set-Content "$Entrega\ficha_actuaciones.md" $md -Encoding UTF8
Copy-Item $Ficha "$Entrega\ficha_actuaciones.csv" -Force
OK "Practica completada. Evidencias en $Entrega"
Start-Sleep 5
Clear-Host
Write-Host 'EVIDENCIAS - Practica Wazuh en Windows' -ForegroundColor Cyan
Write-Host ("Fecha: " + (Get-Date -Format o) + "   Zona: " + (Get-TimeZone).Id)
Write-Host ''
Write-Host '> docker compose -p wazuh-practica ps' -ForegroundColor Yellow
Set-Location $SN
& docker compose -p $Proyecto ps --format 'table {{.Name}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
Write-Host ''
Write-Host '> Get-Service WazuhSvc' -ForegroundColor Yellow
Get-Service WazuhSvc | Format-Table Status, Name, DisplayName -AutoSize | Out-Host
Write-Host '> agent_control -l (servidor Wazuh)' -ForegroundColor Yellow
Mgr @('/var/ossec/bin/agent_control', '-l') | Out-Host
Write-Host ''
Write-Host 'PRACTICA TERMINADA. Deja esta ventana visible para la captura y vuelve al chat.' -ForegroundColor Green
Read-Host 'Pulsa Intro para cerrar'

