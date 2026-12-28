# Builds the installer on a Windows PC: windows-build.ps1 <dev|desktop-vX.Y.Z> <tools folder>
#
# Needs only Git. Go, Python, WiX and the .NET it runs on come from their own sites as fixed versions with a known SHA-256, and are
# unpacked in the tools folder, where Go keeps its files too. Nothing is installed, and no test runs here.
param([Parameter(Mandatory)][string]$Tag, [Parameter(Mandatory)][string]$Tools)
$ErrorActionPreference = 'Stop'

$wanted = @(
  @('go-1.27.5', 'https://go.dev/dl/go1.27.5.windows-amd64.zip',
    'd32fac0b088b92c35df5c230fd5e8a71f3b68c5196c5c53dd349cbcb989e1847'),
  @('python-3.15.3', 'https://www.python.org/ftp/python/3.15.3/python-3.15.3-embed-amd64.zip',
    '7a81e95e5d28752c0a22b3eb6511738ce22749c78d58785bcd41678477b1be50'),
  @('dotnet-11.0.1', 'https://builds.dotnet.microsoft.com/dotnet/Runtime/11.0.1/dotnet-runtime-11.0.1-win-x64.zip',
    'bfe4e37c36ec692183fa8e7a3d5fa623b644f46182a823fc6744c1f8bbe6f91b'),
  # A .nupkg is a zip file.
  @('wix-7.0.1', 'https://api.nuget.org/v3-flatcontainer/wix/7.0.1/wix.7.0.1.nupkg',
    '25209a1f73b20106621f11abe5e1a4e87c1d9f5c596795d246de7bb64446df17')
)
New-Item -ItemType Directory -Force $Tools | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem
# Both apps can build at once and share this folder: one fetches, the other waits.
$lock = New-Object Threading.Mutex($false, 'opsdesk-build-tools')
try { [void]$lock.WaitOne() } catch [Threading.AbandonedMutexException] { }
try {
foreach ($t in $wanted) {
  $name, $url, $sha256 = $t
  $folder = Join-Path $Tools $name
  if (Test-Path $folder) { continue }
  $zip = Join-Path $Tools "$name.zip"
  # Windows' own curl: it goes on where a slow connection broke off, also in the next build.
  for ($try = 1; ; $try++) {
    curl.exe -fsSL --connect-timeout 30 --speed-limit 1000 --speed-time 60 -C - -o $zip $url
    if ($LASTEXITCODE -eq 0) { break }
    if ($try -eq 8) { throw "$name could not be downloaded (curl $LASTEXITCODE)" }
    Start-Sleep 3
  }
  $got = (Get-FileHash $zip -Algorithm SHA256).Hash
  if ($got -ne $sha256) { Remove-Item $zip; throw "$name is not the expected file: SHA-256 is $got" }
  # Under its final name only once it is complete.
  $part = "$folder.part"
  if (Test-Path $part) { Remove-Item -Recurse -Force $part }
  [IO.Compression.ZipFile]::ExtractToDirectory($zip, $part)
  Move-Item $part $folder
  Remove-Item $zip
  "$name ready"
}
} finally { $lock.ReleaseMutex() }

# Git's own shell, beside git.exe: <Git>\cmd\git.exe and <Git>\usr\bin\sh.exe
$git = Split-Path (Split-Path (Get-Command git).Source)
$sh = Join-Path $git 'usr\bin\sh.exe'
if (-not (Test-Path $sh)) { throw "Git for Windows' shell was not found beside git" }

$env:GO_BIN = (Join-Path $Tools 'go-1.27.5\go\bin\go.exe').Replace('\', '/')
$env:PYTHON = (Join-Path $Tools 'python-3.15.3\python.exe').Replace('\', '/')
$env:DOTNET = (Join-Path $Tools 'dotnet-11.0.1\dotnet.exe').Replace('\', '/')
$env:WIX = (Join-Path $Tools 'wix-7.0.1\tools\net8.0\any\wix.dll').Replace('\', '/')
$env:GOPATH = Join-Path $Tools 'gopath'
$env:GOCACHE = Join-Path $Tools 'gocache'
$env:GOENV = 'off'
$env:GOTOOLCHAIN = 'local'
$env:GOTELEMETRY = 'off'
$env:Path = "$git\usr\bin;$git\bin;$env:Path"
$ErrorActionPreference = 'Continue' # what the build says on the error stream is not a failure by itself
& $sh "$PSScriptRoot/build.sh".Replace('\', '/') $Tag 2>&1 | ForEach-Object { "$_" }
if ($LASTEXITCODE -ne 0) { throw "the build failed ($LASTEXITCODE)" }
