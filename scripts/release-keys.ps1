# Run once, by the owner of the repository: makes the two keys that sign the Windows and Android apps, stores them in
# the GitHub environment "release" (only main can use it) and switches publishing on. Needs Git and a signed-in gh.
# The keys stay in the folder OpsDesk-release-keys in your home folder: back it up, and never put it in the repository.
# Run again, it uses the same keys. The public half of the Windows key goes into desktop/internal/update/pubkey.txt.
$ErrorActionPreference = 'Stop'
$repo = 'mrzta/opsdesk-vpn'
$keys = Join-Path $HOME 'OpsDesk-release-keys'
$public = Join-Path $PSScriptRoot '..\desktop\internal\update\pubkey.txt'
$openssl = Join-Path (Split-Path (Split-Path (Get-Command git).Source)) 'usr\bin\openssl.exe'
if (-not (Test-Path $openssl)) { throw "openssl is missing: $openssl" }
function Invoke-Checked([string]$what, [scriptblock]$run) {
  & $run
  if ($LASTEXITCODE) { throw "$what failed" }
}
function Get-Tail([string]$file) {
  $all = [IO.File]::ReadAllBytes($file)
  [Convert]::ToBase64String($all[($all.Length - 32)..($all.Length - 1)])
}

Invoke-Checked 'Signing in to GitHub (gh auth login)' { gh auth status --active *> $null }
New-Item -ItemType Directory -Force $keys | Out-Null
$win = Join-Path $keys 'windows.der'
$pub = Join-Path $keys 'windows-public.der'
$store = Join-Path $keys 'android.p12'
$pass = Join-Path $keys 'android-password.txt'

if (-not (Test-Path $win)) {
  Invoke-Checked 'Making the Windows key' { & $openssl genpkey -algorithm ed25519 -outform DER -out $win }
}
Invoke-Checked 'Reading the Windows key' { & $openssl pkey -inform DER -in $win -pubout -outform DER -out $pub }

if (-not (Test-Path $store)) {
  $random = [byte[]]::new(24)
  $source = [Security.Cryptography.RandomNumberGenerator]::Create()
  $source.GetBytes($random)
  [IO.File]::WriteAllText($pass, [BitConverter]::ToString($random).Replace('-', '').ToLower())
  $key = Join-Path $keys 'android-key.tmp'
  $cert = Join-Path $keys 'android-cert.tmp'
  try {
    Invoke-Checked 'Making the Android key' {
      & $openssl req -x509 -newkey rsa:4096 -sha256 -nodes -days 10950 -subj '/CN=OpsDesk VPN' -keyout $key -out $cert 2> $null
    }
    Invoke-Checked 'Saving the Android key' {
      & $openssl pkcs12 -export -name opsdesk -inkey $key -in $cert -out $store -passout "file:$pass"
    }
  } finally { Remove-Item $key, $cert -Force -ErrorAction SilentlyContinue }
}

$rule = '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}'
Invoke-Checked 'Making the environment' { $rule | gh api -X PUT "repos/$repo/environments/release" --input - --silent }
$allowed = @(gh api "repos/$repo/environments/release/deployment-branch-policies" --jq '.branch_policies[].name')
if ($allowed -notcontains 'main') {
  Invoke-Checked 'Allowing main' { gh api -X POST "repos/$repo/environments/release/deployment-branch-policies" -f name=main --silent }
}
$secrets = [ordered]@{
  DESKTOP_SIGN_KEY     = Get-Tail $win
  ANDROID_KEYSTORE     = [Convert]::ToBase64String([IO.File]::ReadAllBytes($store))
  ANDROID_KEY_ALIAS    = 'opsdesk'
  ANDROID_KEY_PASSWORD = [IO.File]::ReadAllText($pass)
}
foreach ($name in $secrets.Keys) {
  Invoke-Checked "Storing $name" { $secrets[$name] | gh secret set $name --repo $repo --env release }
}

$lines = @([IO.File]::ReadAllLines($public) | Where-Object { $_.StartsWith('#') }) + (Get-Tail $pub)
[IO.File]::WriteAllText($public, ($lines -join "`r`n") + "`r`n")
Invoke-Checked 'Switching publishing on' { gh variable set RELEASE_HERE --repo $repo --body yes }
Write-Host "Done. Back up this folder, it is the only copy of your keys: $keys"
