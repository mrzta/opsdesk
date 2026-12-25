$ErrorActionPreference = "Stop"

function Fail([string]$Message) {
    Write-Error "Release build stopped: $Message"
    exit 1
}

function Invoke-Step([string]$Name, [scriptblock]$Action) {
    Write-Host $Name
    & $Action
    if ($LASTEXITCODE -ne 0) {
        Fail "$Name failed"
    }
}

$androidDir = (Resolve-Path $PSScriptRoot).Path
$repoDir = (Resolve-Path (Join-Path $androidDir "..")).Path
$frontendDir = Join-Path $repoDir "frontend"

Write-Host "Checking Android release version"
# The number of the server and the Windows app: pyproject.toml's, and one more for every commit since it was set.
$base = $null
foreach ($line in Get-Content (Join-Path $repoDir "pyproject.toml")) {
    if (-not $base -and $line -match '^version = "(\d+)\.(\d+)\.(\d+)"') {
        $base = @([int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
    }
}
if (-not $base) { Fail "pyproject.toml has no three-part version" }
if ((& git -C $repoDir rev-parse --is-shallow-repository) -ne "false") {
    Fail "The version needs the whole history: git fetch --unshallow"
}
$chosen = & git -C $repoDir log -1 --format=%H -G "^version = " -- pyproject.toml
$since = & git -C $repoDir rev-list --count "$chosen..HEAD"
if ($LASTEXITCODE -ne 0) { Fail "The version could not be read from git" }
$version = "$($base[0]).$($base[1]).$($base[2] + [int]$since)"
Write-Host "Version $version"

function Compare-Version([string]$Left, [string]$Right) {
    $a = $Left.Split(".")
    $b = $Right.Split(".")
    for ($i = 0; $i -lt 3; $i++) {
        $difference = [int]$a[$i] - [int]$b[$i]
        if ($difference -ne 0) { return $difference }
    }
    return 0
}

$highest = $null
$tags = & git -C $repoDir tag --list "android-v*"
foreach ($tag in $tags) {
    if ($tag -match '^android-v(\d+\.\d+\.\d+)$') {
        $tagVersion = $Matches[1]
        if (-not $highest -or (Compare-Version $tagVersion $highest) -gt 0) {
            $highest = $tagVersion
        }
    }
}
if ($highest -and (Compare-Version $version $highest) -le 0) {
    Fail "version $version is not higher than the newest android-v$highest tag"
}
if (-not $highest) {
    Write-Host "No android-v tag found; checking the configured signing key"
}

$signingFile = $env:OPSDESK_ANDROID_SIGNING
if (-not $signingFile) {
    $signingFile = Join-Path $HOME ".opsdesk-android\signing.properties"
}
if (-not (Test-Path -LiteralPath $signingFile -PathType Leaf)) {
    Fail "Signing key properties not found outside the repository"
}
$signingFile = (Resolve-Path $signingFile).Path
$signingPrefix = $repoDir.TrimEnd("\/")
if ($signingFile -eq $signingPrefix -or $signingFile.StartsWith($signingPrefix + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    Fail "Signing key properties must be outside the repository"
}

$signingValues = @{}
foreach ($line in Get-Content $signingFile) {
    $line = $line.Trim()
    if ($line -match '^([^=]+)=(.*)$') {
        $signingValues[$Matches[1].Trim()] = $Matches[2].Trim()
    }
}
foreach ($name in @("storeFile", "keyAlias", "storePassword")) {
    if (-not $signingValues.ContainsKey($name) -or [string]::IsNullOrWhiteSpace($signingValues[$name])) {
        Fail "Signing properties has no $name"
    }
}
$storeFile = $signingValues["storeFile"]
if (-not [IO.Path]::IsPathRooted($storeFile)) {
    $storeFile = Join-Path (Split-Path $signingFile -Parent) $storeFile
}
if (-not (Test-Path -LiteralPath $storeFile -PathType Leaf)) {
    Fail "Signing keystore file was not found"
}

Write-Host "Building the desktop screens"
Push-Location $frontendDir
try {
    & npm.cmd ci
    if ($LASTEXITCODE -ne 0) { Fail "npm ci failed" }
    & npm.cmd run build:desktop
    if ($LASTEXITCODE -ne 0) { Fail "Desktop screen build failed" }
} finally {
    Pop-Location
}
$indexPath = Join-Path $repoDir "desktop\internal\desk\page\dist\index.html"
if (-not (Test-Path -LiteralPath $indexPath -PathType Leaf)) {
    Fail "Desktop screen build did not create index.html"
}

Push-Location $androidDir
try {
    Write-Host "Running Android unit tests"
    & .\gradlew.bat "-Popsdesk.version=$version" ":app:testDebugUnitTest"
    if ($LASTEXITCODE -ne 0) { Fail "Android unit tests failed" }

    Write-Host "Running Android release lint"
    & .\gradlew.bat "-Popsdesk.version=$version" ":app:lintRelease"
    if ($LASTEXITCODE -ne 0) { Fail "Android release lint failed" }

    Write-Host "Building the signed release APK"
    & .\gradlew.bat "-Popsdesk.version=$version" ":app:assembleRelease"
    if ($LASTEXITCODE -ne 0) { Fail "Android release build failed" }
} finally {
    Pop-Location
}

$apkDir = Join-Path $androidDir "app\build\outputs\apk\release"
$apk = Get-ChildItem -LiteralPath $apkDir -Filter "*.apk" -File |
    Where-Object { $_.Name -notlike "OpsDesk-VPN-*.apk" } |
    Select-Object -First 1
if (-not $apk) {
    Fail "Release build produced no APK"
}

$jar = Get-Command jar -ErrorAction SilentlyContinue
$jarsigner = Get-Command jarsigner -ErrorAction SilentlyContinue
if (-not $jar) { Fail "The JDK jar tool is required to check APK contents" }
if (-not $jarsigner) { Fail "The JDK jarsigner tool is required to verify the APK" }
$entries = & $jar.Source tf $apk.FullName
if ($LASTEXITCODE -ne 0) { Fail "Could not inspect the release APK" }
if ($entries -notcontains "assets/desktop/index.html") {
    Fail "Built APK does not contain assets/desktop/index.html"
}
& $jarsigner.Source -verify -strict $apk.FullName *> $null
if ($LASTEXITCODE -ne 0) { Fail "Built APK signature verification failed" }

$named = Join-Path $apkDir "OpsDesk-VPN-$version.apk"
Copy-Item -LiteralPath $apk.FullName -Destination $named -Force
$hash = (Get-FileHash -LiteralPath $named -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath (Join-Path $apkDir "SHA256SUMS") -Value "$hash  OpsDesk-VPN-$version.apk" -Encoding ascii
Write-Host $named
