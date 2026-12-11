$ErrorActionPreference = 'Stop'
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw 'Zainstaluj i uruchom Docker Desktop z Docker Compose.' }
$secretDir = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'ZeroTrust-sekrety'
if (Test-Path -LiteralPath $secretDir) { throw "Katalog już istnieje: $secretDir. Nie nadpisano istniejących sekretów." }
New-Item -ItemType Directory -Path $secretDir | Out-Null
$userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& icacls.exe $secretDir /inheritance:r /grant:r "*${userSid}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Nie udało się ograniczyć uprawnień: $secretDir" }
function New-RandomSecret([int]$count) {
    $bytes = New-Object byte[] $count
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','-').Replace('/','_')
}
foreach ($name in @('admin_password','client_secret','user_password','operator_password','ingest_secret','cookie_secret')) {
    [IO.File]::WriteAllText((Join-Path $secretDir $name), (New-RandomSecret 32), [Text.Encoding]::ASCII)
}
docker run --rm --volume "${secretDir}:/certs" alpine/openssl:3.5.8 req -x509 -newkey rsa:3072 -nodes -days 30 -keyout /certs/tls.key -out /certs/tls.crt -subj '/CN=id.localtest.me' -addext 'subjectAltName=DNS:id.localtest.me'
if ($LASTEXITCODE -ne 0) { throw "Nie utworzono certyfikatu. Niepełny katalog: $secretDir" }
Write-Host "Sekrety lokalne: $secretDir. Ustaw ZT_SECRETS_DIR według README."
