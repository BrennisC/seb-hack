Add-Type -AssemblyName System.IO.Compression

$sebPath = Join-Path $PSScriptRoot "EMSI-2026I.seb"
$sebBytes = [System.IO.File]::ReadAllBytes($sebPath)

# Step 1: Decompress outer GZip
$mem = New-Object System.IO.MemoryStream(,$sebBytes)
$gzip = New-Object System.IO.Compression.GZipStream($mem, [System.IO.Compression.CompressionMode]::Decompress)
$inner = New-Object System.IO.MemoryStream
$gzip.CopyTo($inner)
$data = $inner.ToArray()
$gzip.Close(); $inner.Close(); $mem.Close()

# Step 2: Verify and strip "pwcc" prefix
$prefix = [System.Text.Encoding]::ASCII.GetString($data[0..3])
Write-Output "Inner prefix: $prefix"
Write-Output "Inner size: $($data.Length) bytes"

if ($prefix -ne "pwcc") {
    Write-Output "ERROR: Expected 'pwcc' prefix, got '$prefix'"
    exit 1
}

# Step 3: Extract encryption parameters
$nonSecretLen = 2
$saltSize = 8
$ivSize = 16
$hmacSize = 32
$iterations = 10000
$keySize = 32

$encryptedPayload = $data[4..$($data.Length - 1)]

$version = $encryptedPayload[0]
$options = $encryptedPayload[1]
$cryptSalt = $encryptedPayload[2..9]
$authSalt = $encryptedPayload[10..17]
$iv = $encryptedPayload[18..33]
$cipherAndHmac = $encryptedPayload[34..$($encryptedPayload.Length - 1)]

Write-Output "Version: $version"
Write-Output "Options: 0x$($options.ToString('X2'))"
Write-Output "CryptSalt: $([System.BitConverter]::ToString($cryptSalt).Replace('-',''))"
Write-Output "AuthSalt: $([System.BitConverter]::ToString($authSalt).Replace('-',''))"
Write-Output "IV: $([System.BitConverter]::ToString($iv).Replace('-',''))"

# Step 4: Password list
$passwords = @(
    "",
    "password",
    "seb",
    "admin",
    "1234",
    "12345",
    "123456",
    "seb2024",
    "seb2025",
    "seb2026",
    "SEB",
    "SafeExamBrowser",
    "safeexambrowser",
    "emsi",
    "EMSI",
    "exam",
    "Exam2026",
    "ETH",
    "admin123",
    "test",
    "pass"
)

Write-Output ""
Write-Output "=== Trying passwords ==="

$decrypted = $null
$foundPassword = $null

foreach ($pwd in $passwords) {
    $displayPwd = if ($pwd -eq "") { "<empty>" } else { $pwd }
    try {
        # Hash the password with SHA-256 (as SEB does for pwcc mode)
        if ($pwd -eq "") {
            $hashedPwd = ""
        } else {
            $sha = [System.Security.Cryptography.SHA256Managed]::new()
            $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($pwd))
            $hashedPwd = [System.BitConverter]::ToString($hash).Replace("-", "").ToLower()
        }

        # Derive crypt key (must use byte[] not IEnumerable)
        $derive1 = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($hashedPwd, $cryptSalt, $iterations)
        $cryptKey = [byte[]]($derive1.GetBytes($keySize))
        $derive1.Dispose()

        # Derive auth key
        $derive2 = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($hashedPwd, $authSalt, $iterations)
        $authKey = [byte[]]($derive2.GetBytes($keySize))
        $derive2.Dispose()

        # Verify HMAC
        $hmac = New-Object System.Security.Cryptography.HMACSHA256(,$authKey)
        $dataToVerify = [byte[]]($encryptedPayload[0..$($encryptedPayload.Length - $hmacSize - 1)])
        $expectedHmac = [byte[]]($encryptedPayload[$($encryptedPayload.Length - $hmacSize)..$($encryptedPayload.Length - 1)])
        $computedHmac = $hmac.ComputeHash($dataToVerify)
        $hmac.Dispose()

        $hmacMatch = $true
        for ($i = 0; $i -lt $hmacSize; $i++) {
            if ($computedHmac[$i] -ne $expectedHmac[$i]) {
                $hmacMatch = $false
                break
            }
        }

        if (-not $hmacMatch) {
            Write-Output "  $displayPwd -> FAIL (HMAC mismatch)"
            continue
        }

        # HMAC matches! Now decrypt
        $aes = [System.Security.Cryptography.AesManaged]::new()
        $aes.KeySize = 256
        $aes.BlockSize = 128
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $cryptKey
        $aes.IV = [byte[]]$iv

        $decryptor = $aes.CreateDecryptor()
        $ciphertextOffset = $nonSecretLen + $saltSize * 2 + $ivSize
        $ciphertextLen = $encryptedPayload.Length - $hmacSize - $ciphertextOffset
        $ciphertext = [byte[]]($encryptedPayload[$ciphertextOffset..$($ciphertextOffset + $ciphertextLen - 1)])
        $decryptedBytes = $decryptor.TransformFinalBlock($ciphertext, 0, $ciphertext.Length)
        $decryptor.Dispose()
        $aes.Dispose()

        # Decompress inner GZip
        $innerMem = New-Object System.IO.MemoryStream(,$decryptedBytes)
        $innerGzip = New-Object System.IO.Compression.GZipStream($innerMem, [System.IO.Compression.CompressionMode]::Decompress)
        $xmlStream = New-Object System.IO.MemoryStream
        $innerGzip.CopyTo($xmlStream)
        $xmlBytes = $xmlStream.ToArray()
        $innerGzip.Close(); $xmlStream.Close(); $innerMem.Close()

        $xmlContent = [System.Text.Encoding]::UTF8.GetString($xmlBytes)

        $decrypted = $xmlContent
        $foundPassword = $pwd
        Write-Output "  $displayPwd -> SUCCESS! Decrypted."
        break
    }
    catch {
        Write-Output "  $displayPwd -> FAIL ($($_.Exception.Message))"
    }
}

if ($foundPassword -ne $null) {
    Write-Output ""
    Write-Output "========================================="
    Write-Output "PASSWORD FOUND: '$foundPassword'"
    Write-Output "========================================="
    Write-Output ""
    # Save decrypted XML
    $outPath = Join-Path $PSScriptRoot "EMSI-2026I_decrypted.xml"
    [System.IO.File]::WriteAllText($outPath, $decrypted, [System.Text.Encoding]::UTF8)
    Write-Output "Decrypted XML saved to: $outPath"
    Write-Output ""
    Write-Output "--- Decrypted XML (first 2000 chars) ---"
    if ($decrypted.Length -gt 2000) {
        Write-Output $decrypted.Substring(0, 2000)
        Write-Output "... (truncated)"
    } else {
        Write-Output $decrypted
    }
} else {
    Write-Output ""
    Write-Output "No password found in common list."
    Write-Output "Run with -ExtendedList to try more passwords."
}
