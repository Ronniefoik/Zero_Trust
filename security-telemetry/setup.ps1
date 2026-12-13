$ErrorActionPreference = 'Stop'
$secretDir = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'ZeroTrust-sekrety'
$setup = Join-Path $PSScriptRoot '../scripts/setup_secrets.py'
# First install requirements.txt in your Python environment, as described in READMEAPI.md.
python $setup --directory $secretDir
if ($LASTEXITCODE -ne 0) { throw 'Nie utworzono sekretów. Sprawdź komunikat skryptu; istniejący katalog nie jest nadpisywany.' }
Write-Host "Ustaw ZT_SECRETS_DIR na $secretDir."
