<#
.SYNOPSIS
    Extrae la startURL de un archivo .seb (Safe Exam Browser).
.DESCRIPTION
    Soporta los formatos pwcc (password), pswd (password legacy) y plnd (sin encriptar).
.PARAMETER Path
    Ruta al archivo .seb. Acepta paths absolutos, relativos, o solo un nombre (se busca junto al script).
.PARAMETER Password
    Contraseña para desencriptar archivos pwcc/pswd.
.EXAMPLE
    .\url_seb.ps1
    .\url_seb.ps1 "C:\Users\yo\Downloads\mi-examen.seb"
    .\url_seb.ps1 "mi-examen.seb" -Password "clave123"
#>

param(
    [Parameter(Position = 0)]
    [string]$Path = "../../EMSI-2026I.seb",

    [string]$Password = ""
)

Add-Type -AssemblyName System.IO.Compression
$ErrorActionPreference = "Stop"

# ─── Constants ──────────────────────────────────────────────
$SALT_SIZE  = 8
$IV_SIZE    = 16
$HMAC_SIZE  = 32
$ITERATIONS = 10000
$KEY_SIZE   = 32
$PREFIX_LEN = 4
$NON_SECRET = 2

# ─── Helpers ────────────────────────────────────────────────

function Resolve-SecretPath([string]$raw) {
    if ([System.IO.Path]::IsPathRooted($raw)) { return $raw }
    return Join-Path $PSScriptRoot $raw
}

function Decompress-GZip([byte[]]$data) {
    $mem = [System.IO.MemoryStream]::new($data)
    $gz  = [System.IO.Compression.GZipStream]::new($mem, [System.IO.Compression.CompressionMode]::Decompress)
    $out = [System.IO.MemoryStream]::new()
    $gz.CopyTo($out)
    $gz.Close(); $mem.Close()
    $result = $out.ToArray(); $out.Close()
    return $result
}

function Derive-Keys([string]$pw, [byte[]]$cryptSalt, [byte[]]$authSalt) {
    if ($pw -ne "") {
        $sha = [System.Security.Cryptography.SHA256Managed]::new()
        $pw  = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($pw))).Replace("-", "").ToLower()
    }
    $d1 = [System.Security.Cryptography.Rfc2898DeriveBytes]::new($pw, $cryptSalt, $ITERATIONS)
    $ck = [byte[]]$d1.GetBytes($KEY_SIZE); $d1.Dispose()
    $d2 = [System.Security.Cryptography.Rfc2898DeriveBytes]::new($pw, $authSalt, $ITERATIONS)
    $ak = [byte[]]$d2.GetBytes($KEY_SIZE); $d2.Dispose()
    return @{ CryptKey = $ck; AuthKey = $ak }
}

function Get-XmlFromEncryptedPayload([byte[]]$payload, [string]$password) {
    $cs = [byte[]]($payload[$NON_SECRET..($NON_SECRET + $SALT_SIZE - 1)])
    $as = [byte[]]($payload[($NON_SECRET + $SALT_SIZE)..($NON_SECRET + 2 * $SALT_SIZE - 1)])
    $iv = [byte[]]($payload[($NON_SECRET + 2 * $SALT_SIZE)..($NON_SECRET + 2 * $SALT_SIZE + $IV_SIZE - 1)])

    $keys = Derive-Keys $password $cs $as

    $dataToVerify = [byte[]]($payload[0..($payload.Length - $HMAC_SIZE - 1)])
    $expectedHmac = [byte[]]($payload[($payload.Length - $HMAC_SIZE)..($payload.Length - 1)])
    $hmac = New-Object System.Security.Cryptography.HMACSHA256(, $keys.AuthKey)
    $computedHmac = $hmac.ComputeHash($dataToVerify); $hmac.Dispose()
    for ($i = 0; $i -lt $HMAC_SIZE; $i++) {
        if ($computedHmac[$i] -ne $expectedHmac[$i]) {
            Write-Error "HMAC mismatch - wrong password?"
            exit 1
        }
    }

    $aes = [System.Security.Cryptography.AesManaged]::new()
    $aes.KeySize = 256; $aes.BlockSize = 128; $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = $keys.CryptKey; $aes.IV = $iv

    $ctOff = $NON_SECRET + 2 * $SALT_SIZE + $IV_SIZE
    $ctLen = $payload.Length - $HMAC_SIZE - $ctOff
    $ct    = [byte[]]($payload[$ctOff..($ctOff + $ctLen - 1)])
    $decryptor = $aes.CreateDecryptor()
    $decrypted = $decryptor.TransformFinalBlock($ct, 0, $ct.Length)
    $decryptor.Dispose(); $aes.Dispose()

    return [Text.Encoding]::UTF8.GetString((Decompress-GZip $decrypted))
}

function Get-StartUrlFromXml([string]$xml) {
    if ($xml -match '<key>startURL</key>\s*<string>(.*?)</string>') {
        return $Matches[1]
    }
    Write-Error "startURL not found in config"
    exit 1
}

# ─── Main ───────────────────────────────────────────────────

$sebPath = Resolve-SecretPath $Path
if (-not (Test-Path $sebPath)) {
    Write-Error "File not found: $sebPath"
    exit 1
}

$data   = Decompress-GZip ([IO.File]::ReadAllBytes($sebPath))
$prefix = [Text.Encoding]::ASCII.GetString($data[0..3])

if ($prefix -eq "plnd") {
    $xml = [Text.Encoding]::UTF8.GetString((Decompress-GZip $data[$PREFIX_LEN..($data.Length - 1)]))
    Write-Output (Get-StartUrlFromXml $xml)
    exit 0
}

if ($prefix -in @("pwcc", "pswd")) {
    $payload = [byte[]]($data[$PREFIX_LEN..($data.Length - 1)])
    $xml     = Get-XmlFromEncryptedPayload $payload $Password
    Write-Output (Get-StartUrlFromXml $xml)
    exit 0
}

Write-Error "Unknown prefix: $prefix"
exit 1
