<#
.SYNOPSIS
    Parchea un archivo .seb para permitir ejecución en máquina virtual.
.DESCRIPTION
    Desencripta un .seb, aplica modificaciones (allowVirtualMachine, createNewDesktop, enableAltTab),
    y re-empaqueta el archivo. Soporta formatos pwcc, pswd, y plnd.
.PARAMETER InputSeb
    Ruta al .seb de entrada. Acepta paths absolutos, relativos, o nombre junto al script.
.PARAMETER OutputSeb
    Ruta al .seb de salida. Si se omite, se genera como {nombre}_vm.seb en la misma carpeta que el input.
.PARAMETER Password
    Contraseña para desencriptar/re-encriptar archivos pwcc/pswd.
.PARAMETER AllowVM
    Cambia allowVirtualMachine a true. Activado por defecto.
.PARAMETER DisableKiosk
    Cambia createNewDesktop a false. Activado por defecto.
.PARAMETER DisableAltTab
    Cambia enableAltTab a false. Activado por defecto.
.PARAMETER AllowMultipleDisplays
    Cambia allowedDisplaysMaxNumber a 10 y allowedDisplaysIgnoreFailure a true. Activado por defecto.
.PARAMETER EnableExitKeys
    Cambia ignoreExitKeys a false y borra hashedQuitPassword. Activado por defecto.
.EXAMPLE
    .\patch_seb.ps1
    .\patch_seb.ps1 "mi-examen.seb"
    .\patch_seb.ps1 "mi-examen.seb" -OutputSeb "mi-examen_vm.seb"
    .\patch_seb.ps1 "mi-examen.seb" -DisableKiosk:$false
#>

param(
    [Parameter(Position = 0)]
    [string]$InputSeb = "../EMSI-2026I.seb",

    [string]$OutputSeb = "",

    [string]$Password = "",

    [switch]$AllowVM = $true,

    [switch]$DisableKiosk = $true,

    [switch]$DisableAltTab = $false,

    [switch]$AllowMultipleDisplays = $true,

    [switch]$EnableExitKeys = $true,

    [switch]$AllowSwitchToApps = $true,

    [switch]$DisableKeyHooks = $true,

    [switch]$DisableProcessMonitor = $true,

    [string]$EmbedAI = "",

    [switch]$ShareClipboard = $true
)

Add-Type -AssemblyName System.IO.Compression
$ErrorActionPreference = "Stop"

# ─── Constants ──────────────────────────────────────────────
$PREFIX       = "pwcc"
$NON_SECRET   = 2
$SALT_SIZE    = 8
$IV_SIZE      = 16
$HMAC_SIZE    = 32
$ITERATIONS   = 10000
$KEY_SIZE     = 32
$VERSION      = [byte]2
$OPTIONS      = [byte]0x01

# ─── Helpers ────────────────────────────────────────────────

function Resolve-SecretPath([string]$raw) {
    if ([System.IO.Path]::IsPathRooted($raw)) { return $raw }
    return Join-Path $PSScriptRoot $raw
}

function Compress-GZip([byte[]]$data) {
    $out = New-Object System.IO.MemoryStream
    $gz  = New-Object System.IO.Compression.GZipStream($out, [System.IO.Compression.CompressionMode]::Compress)
    $gz.Write($data, 0, $data.Length)
    $gz.Close()
    $result = $out.ToArray(); $out.Close()
    return $result
}

function Decompress-GZip([byte[]]$data) {
    $mem  = New-Object System.IO.MemoryStream(, $data)
    $gz   = New-Object System.IO.Compression.GZipStream($mem, [System.IO.Compression.CompressionMode]::Decompress)
    $out  = New-Object System.IO.MemoryStream
    $gz.CopyTo($out)
    $gz.Close()
    $result = $out.ToArray(); $out.Close(); $mem.Close()
    return $result
}

function Derive-Keys([string]$password, [byte[]]$cryptSalt, [byte[]]$authSalt) {
    if ($password -ne "") {
        $sha = [System.Security.Cryptography.SHA256Managed]::new()
        $password = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($password))).Replace("-", "").ToLower()
    }
    $d1 = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($password, $cryptSalt, $ITERATIONS)
    $ck = [byte[]]($d1.GetBytes($KEY_SIZE)); $d1.Dispose()
    $d2 = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($password, $authSalt, $ITERATIONS)
    $ak = [byte[]]($d2.GetBytes($KEY_SIZE)); $d2.Dispose()
    return @{ CryptKey = $ck; AuthKey = $ak }
}

function Encrypt-WithPassword([byte[]]$plaintext, [string]$password) {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $cryptSalt = New-Object byte[] $SALT_SIZE
    $authSalt  = New-Object byte[] $SALT_SIZE
    $iv        = New-Object byte[] $IV_SIZE
    $rng.GetBytes($cryptSalt); $rng.GetBytes($authSalt); $rng.GetBytes($iv)

    $keys = Derive-Keys $password $cryptSalt $authSalt

    $aes = [System.Security.Cryptography.AesManaged]::new()
    $aes.KeySize = 256; $aes.BlockSize = 128
    $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = [byte[]]($keys.CryptKey); $aes.IV = [byte[]]$iv

    $encryptor  = $aes.CreateEncryptor()
    $ciphertext = $encryptor.TransformFinalBlock($plaintext, 0, $plaintext.Length)
    $encryptor.Dispose(); $aes.Dispose()

    $payload = New-Object byte[] ($NON_SECRET + $SALT_SIZE + $SALT_SIZE + $IV_SIZE + $ciphertext.Length + $HMAC_SIZE)
    $offset = 0
    $payload[$offset++] = $VERSION
    $payload[$offset++] = $OPTIONS
    [Array]::Copy($cryptSalt, 0, $payload, $offset, $SALT_SIZE); $offset += $SALT_SIZE
    [Array]::Copy($authSalt, 0, $payload, $offset, $SALT_SIZE); $offset += $SALT_SIZE
    [Array]::Copy($iv, 0, $payload, $offset, $IV_SIZE); $offset += $IV_SIZE
    [Array]::Copy($ciphertext, 0, $payload, $offset, $ciphertext.Length); $offset += $ciphertext.Length

    $hmac = New-Object System.Security.Cryptography.HMACSHA256(, $keys.AuthKey)
    $computedHmac = $hmac.ComputeHash($payload, 0, $offset)
    [Array]::Copy($computedHmac, 0, $payload, $offset, $HMAC_SIZE)
    $hmac.Dispose()
    return $payload
}

function Decrypt-WithPassword([byte[]]$payload, [string]$password) {
    $cs = [byte[]]($payload[$NON_SECRET..($NON_SECRET + $SALT_SIZE - 1)])
    $as = [byte[]]($payload[($NON_SECRET + $SALT_SIZE)..($NON_SECRET + $SALT_SIZE * 2 - 1)])
    $iv = [byte[]]($payload[($NON_SECRET + $SALT_SIZE * 2)..($NON_SECRET + $SALT_SIZE * 2 + $IV_SIZE - 1)])

    $keys = Derive-Keys $password $cs $as

    $dataToVerify  = [byte[]]($payload[0..($payload.Length - $HMAC_SIZE - 1)])
    $expectedHmac  = [byte[]]($payload[($payload.Length - $HMAC_SIZE)..($payload.Length - 1)])
    $hmac          = New-Object System.Security.Cryptography.HMACSHA256(, $keys.AuthKey)
    $computedHmac  = $hmac.ComputeHash($dataToVerify); $hmac.Dispose()
    for ($i = 0; $i -lt $HMAC_SIZE; $i++) {
        if ($computedHmac[$i] -ne $expectedHmac[$i]) { return $null }
    }

    $aes = [System.Security.Cryptography.AesManaged]::new()
    $aes.KeySize = 256; $aes.BlockSize = 128
    $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = [byte[]]($keys.CryptKey); $aes.IV = [byte[]]$iv

    $ctOff  = $NON_SECRET + $SALT_SIZE * 2 + $IV_SIZE
    $ctLen  = $payload.Length - $HMAC_SIZE - $ctOff
    $ct     = [byte[]]($payload[$ctOff..($ctOff + $ctLen - 1)])
    $decryptor = $aes.CreateDecryptor()
    $plaintext = $decryptor.TransformFinalBlock($ct, 0, $ct.Length)
    $decryptor.Dispose(); $aes.Dispose()
    return $plaintext
}

function Apply-Patches([string]$xml) {
    $changed = $false
    if ($AllowVM) {
        if ($xml -match '<key>allowVirtualMachine</key>\s*<true\s*/>') {
            Write-Host "  allowVirtualMachine already true, skipping."
        } else {
            $script:xml = $script:xml -replace '(<key>allowVirtualMachine</key>\s*)<false\s*/>', '$1<true />'
            $changed = $true
            Write-Host "  allowVirtualMachine -> true"
        }
    }
    if ($DisableKiosk) {
        if ($xml -match '<key>createNewDesktop</key>\s*<false\s*/>') {
            Write-Host "  createNewDesktop already false, skipping."
        } else {
            $script:xml = $script:xml -replace '(<key>createNewDesktop</key>\s*)<true\s*/>', '$1<false />'
            $changed = $true
            Write-Host "  createNewDesktop -> false"
        }
    }
    if ($DisableAltTab) {
        if ($xml -match '<key>enableAltTab</key>\s*<false\s*/>') {
            Write-Host "  enableAltTab already false, skipping."
        } else {
            $script:xml = $script:xml -replace '(<key>enableAltTab</key>\s*)<true\s*/>', '$1<false />'
            $changed = $true
            Write-Host "  enableAltTab -> false"
        }
    }
    if ($AllowMultipleDisplays) {
        if ($xml -match '<key>allowedDisplaysMaxNumber</key>\s*<integer>10</integer>') {
            Write-Host "  allowedDisplaysMaxNumber already 10, skipping."
        } else {
            $script:xml = $script:xml -replace '(<key>allowedDisplaysMaxNumber</key>\s*)<integer>\d+</integer>', '$1<integer>10</integer>'
            $changed = $true
            Write-Host "  allowedDisplaysMaxNumber -> 10"
        }
        if ($xml -match '<key>allowedDisplaysIgnoreFailure</key>\s*<true\s*/>') {
            Write-Host "  allowedDisplaysIgnoreFailure already true, skipping."
        } else {
            $script:xml = $script:xml -replace '(<key>allowedDisplaysIgnoreFailure</key>\s*)<false\s*/>', '$1<true />'
            $changed = $true
            Write-Host "  allowedDisplaysIgnoreFailure -> true"
        }
    }
    if ($EnableExitKeys) {
        if ($xml -match '<key>ignoreExitKeys</key>\s*<false\s*/>') {
            Write-Host "  ignoreExitKeys already false, skipping."
        } else {
            $script:xml = $script:xml -replace '(<key>ignoreExitKeys</key>\s*)<true\s*/>', '$1<false />'
            $changed = $true
            Write-Host "  ignoreExitKeys -> false"
        }
        $before = $script:xml
        $script:xml = $script:xml -replace '<key>hashedQuitPassword</key>\s*<string>[^<]*</string>', '<key>hashedQuitPassword</key><string />'
        if ($script:xml -ne $before) {
            $changed = $true
            Write-Host "  hashedQuitPassword -> cleared"
        } else {
            Write-Host "  hashedQuitPassword already empty, skipping."
        }
    }
    if ($AllowSwitchToApps) {
        if ($xml -match '<key>allowSwitchToApplications</key>\s*<true\s*/>') {
            Write-Host "  allowSwitchToApplications already true, skipping."
        } else {
            $script:xml = $script:xml -replace '(<key>allowSwitchToApplications</key>\s*)<false\s*/>', '$1<true />'
            $changed = $true
            Write-Host "  allowSwitchToApplications -> true"
        }
    }
    if ($DisableKeyHooks) {
        if ($xml -match '<key>hookKeys</key>\s*<false\s*/>') {
            Write-Host "  hookKeys already false, skipping."
        } else {
            $script:xml = $script:xml -replace '(<key>hookKeys</key>\s*)<true\s*/>', '$1<false />'
            $changed = $true
            Write-Host "  hookKeys -> false"
        }
    }
    if ($DisableProcessMonitor) {
        if ($xml -match '<key>monitorProcesses</key>\s*<false\s*/>') {
            Write-Host "  monitorProcesses already false, skipping."
        } else {
            $script:xml = $script:xml -replace '(<key>monitorProcesses</key>\s*)<true\s*/>', '$1<false />'
            $changed = $true
            Write-Host "  monitorProcesses -> false"
        }
    }
    if ($ShareClipboard) {
        if ($xml -match '<key>enablePrivateClipboard</key>\s*<false\s*/>') {
            Write-Host "  enablePrivateClipboard already false, skipping."
        } else {
            $script:xml = $script:xml -replace '(<key>enablePrivateClipboard</key>\s*)<true\s*/>', '$1<false />'
            $changed = $true
            Write-Host "  enablePrivateClipboard -> false"
        }
    }
    if ($EmbedAI -ne "") {
        $resourceXml = @"
    <dict>
        <key>active</key>
        <true />
        <key>autoOpen</key>
        <true />
        <key>identifier</key>
        <string>ai-assistant</string>
        <key>title</key>
        <string>Asistente IA</string>
        <key>url</key>
        <string>$EmbedAI</string>
        <key>resourceData</key>
        <string />
        <key>resourceDataFilename</key>
        <string />
        <key>resourceDataLauncher</key>
        <integer>0</integer>
        <key>linkURL</key>
        <string />
        <key>refererFilter</key>
        <string />
        <key>resetSession</key>
        <false />
        <key>key</key>
        <string />
        <key>modifiers</key>
        <string />
        <key>confirm</key>
        <false />
        <key>confirmText</key>
        <string />
        <key>showButton</key>
        <true />
        <key>resourceIcons</key>
        <array />
        <key>URLFilterRules</key>
        <array />
        <key>additionalResources</key>
        <array />
    </dict>
"@
        $before = $script:xml
        $script:xml = $script:xml -replace '(<key>additionalResources</key>\s*)<array>\s*</array>', "`$1<array>`n$resourceXml`n</array>"
        $script:xml = $script:xml -replace '(<key>additionalResources</key>\s*)<array\s*/>', "`$1<array>`n$resourceXml`n</array>"
        if ($script:xml -ne $before) {
            $changed = $true
            Write-Host "  additionalResources -> AI embedded: $EmbedAI"
        } else {
            Write-Host "  additionalResources already populated, skipping EmbedAI."
        }
    }
    return $changed
}

# ─── Main ───────────────────────────────────────────────────

$inputPath = Resolve-SecretPath $InputSeb
if (-not (Test-Path $inputPath)) {
    Write-Error "File not found: $inputPath"
    exit 1
}

if ($OutputSeb -eq "") {
    $baseName   = [System.IO.Path]::GetFileNameWithoutExtension($inputPath)
    $outputDir  = Join-Path $PSScriptRoot "..\outputs"
    $OutputSeb  = Join-Path $outputDir "${baseName}_v5.seb"
}
$outputPath = Resolve-SecretPath $OutputSeb

Write-Output "=== Reading $InputSeb ==="
$sebBytes = [System.IO.File]::ReadAllBytes($inputPath)

Write-Output "[1/4] Decompressing outer GZip..."
$innerData = Decompress-GZip $sebBytes

$actualPrefix = [System.Text.Encoding]::ASCII.GetString($innerData[0..3])
Write-Output "[2/4] Inner prefix: $actualPrefix"

# ── Extract XML ──
switch ($actualPrefix) {
    "plnd" {
        Write-Output "[3/4] Plain format - no decryption needed."
        $xml = [Text.Encoding]::UTF8.GetString((Decompress-GZip $innerData[$PREFIX.Length..($innerData.Length - 1)]))
    }
    { $_ -in @("pwcc", "pswd") } {
        Write-Output "[3/4] Decrypting with password '$Password'..."
        $encPayload  = [byte[]]($innerData[$PREFIX.Length..($innerData.Length - 1)])
        $decompressed = Decrypt-WithPassword $encPayload $Password
        if ($null -eq $decompressed) {
            Write-Error "Decryption failed - wrong password?"
            exit 1
        }
        $xml = [Text.Encoding]::UTF8.GetString((Decompress-GZip $decompressed))
    }
    default {
        Write-Error "Unknown prefix: $actualPrefix"
        exit 1
    }
}
Write-Output "[4/4] Applying modifications..."
$patched = Apply-Patches $xml
if (-not $patched) {
    Write-Output "No changes needed - output would be identical."
    exit 0
}

# ── Re-package ──
Write-Output "Re-packaging to $OutputSeb..."
$newXmlBytes   = [Text.Encoding]::UTF8.GetBytes($xml)
$innerGz       = Compress-GZip $newXmlBytes

switch ($actualPrefix) {
    "plnd" {
        $prefixed = New-Object byte[] ($PREFIX.Length + $innerGz.Length)
        [Array]::Copy([Text.Encoding]::UTF8.GetBytes("plnd"), 0, $prefixed, 0, $PREFIX.Length)
        [Array]::Copy($innerGz, 0, $prefixed, $PREFIX.Length, $innerGz.Length)
    }
    { $_ -in @("pwcc", "pswd") } {
        $encPayload = Encrypt-WithPassword $innerGz $Password
        $prefixed   = New-Object byte[] ($PREFIX.Length + $encPayload.Length)
        [Array]::Copy([Text.Encoding]::UTF8.GetBytes($PREFIX), 0, $prefixed, 0, $PREFIX.Length)
        [Array]::Copy($encPayload, 0, $prefixed, $PREFIX.Length, $encPayload.Length)
    }
}

$finalData = Compress-GZip $prefixed
[System.IO.File]::WriteAllBytes($outputPath, $finalData)

Write-Output ""
Write-Output "========================================="
Write-Output " DONE: $OutputSeb ($($finalData.Length) bytes)"
Write-Output "========================================="
