# Сборка APK для CashTracker без Gradle: aapt2 + javac + d8 + zipalign + apksigner.
# Требуется JDK 17 и Android SDK (platforms;android-34, build-tools;34.0.0).
#
# Запуск:  powershell -ExecutionPolicy Bypass -File android\build.ps1
# Или:     android\build.cmd

[CmdletBinding()]
param(
  [string]$VersionName = '0.2',
  [int]$VersionCode = 2,
  [string]$CopyTo = ([Environment]::GetFolderPath('Desktop'))
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = $PSScriptRoot
$appRoot = Split-Path $root -Parent
$platform = 'android-34'
$buildToolsVersion = '34.0.0'
$minSdk = 27
$targetSdk = 34

function Invoke-Tool {
  param(
    [Parameter(Mandatory = $true)][string]$Tool,
    [string[]]$Arguments = @()
  )

  Write-Verbose "Запуск: $Tool $($Arguments -join ' ')"

  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    & $Tool @Arguments
    $code = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previous
  }

  if ($code -ne 0) {
    throw "Команда завершилась с ошибкой ($code): $Tool"
  }
}

function Resolve-JavaHome {
  $candidates = @()
  if ($env:JAVA_HOME) { $candidates += $env:JAVA_HOME.TrimEnd('\') }
  $candidates += (Get-ChildItem 'C:\Program Files\Eclipse Adoptium' -Directory -ErrorAction SilentlyContinue |
    Sort-Object Name -Descending | ForEach-Object { $_.FullName })

  foreach ($candidate in $candidates) {
    if ($candidate -and (Test-Path (Join-Path $candidate 'bin\javac.exe'))) { return $candidate }
  }

  throw 'Не найден JDK 17. Установка: winget install -e --id EclipseAdoptium.Temurin.17.JDK'
}

function Resolve-Sdk {
  foreach ($candidate in @($env:ANDROID_HOME, $env:ANDROID_SDK_ROOT, 'C:\Android\Sdk')) {
    if (-not $candidate) { continue }
    $trimmed = $candidate.TrimEnd('\')
    if (Test-Path (Join-Path $trimmed "platforms\$platform\android.jar")) { return $trimmed }
  }

  throw "Не найден Android SDK с platforms;$platform. Установка: sdkmanager platforms;$platform build-tools;$buildToolsVersion"
}

function Add-ZipEntry {
  param(
    [Parameter(Mandatory = $true)][System.IO.Compression.ZipArchive]$Archive,
    [Parameter(Mandatory = $true)][string]$EntryName,
    [Parameter(Mandatory = $true)][string]$SourcePath
  )

  $entry = $Archive.CreateEntry($EntryName, [System.IO.Compression.CompressionLevel]::Optimal)
  $stream = $entry.Open()
  try {
    $bytes = [System.IO.File]::ReadAllBytes($SourcePath)
    $stream.Write($bytes, 0, $bytes.Length)
  } finally {
    $stream.Dispose()
  }
}

$javaHome = Resolve-JavaHome
$sdk = Resolve-Sdk
$buildTools = Join-Path $sdk "build-tools\$buildToolsVersion"
$androidJar = Join-Path $sdk "platforms\$platform\android.jar"

$env:JAVA_HOME = $javaHome
$env:PATH = (Join-Path $javaHome 'bin') + ';' + $env:PATH

foreach ($tool in @('aapt2.exe', 'd8.bat', 'zipalign.exe', 'apksigner.bat')) {
  if (-not (Test-Path (Join-Path $buildTools $tool))) {
    throw "Не найден $tool в $buildTools"
  }
}

Write-Host "JDK: $javaHome"
Write-Host "SDK: $sdk"

$outDir = Join-Path $root 'build'
$assetsDir = Join-Path $outDir 'assets'
$classesDir = Join-Path $outDir 'classes'
$dexDir = Join-Path $outDir 'dex'
$resZip = Join-Path $outDir 'resources.zip'
$baseApk = Join-Path $outDir 'base.apk'
$alignedApk = Join-Path $outDir 'aligned.apk'
$finalApk = Join-Path $outDir "CashTracker-$VersionName.apk"
$keystore = Join-Path $root 'keystore\debug.keystore'

if (Test-Path $outDir) { Remove-Item $outDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $assetsDir, $classesDir, $dexDir | Out-Null

Write-Host 'Копирую веб-приложение в assets...'
foreach ($item in @('index.html', 'css', 'js', 'icons', 'manifest.webmanifest', 'sw.js')) {
  $source = Join-Path $appRoot $item
  if (-not (Test-Path $source)) { throw "Не найден $source" }
  Copy-Item $source -Destination $assetsDir -Recurse -Force
}

Write-Host 'Компилирую ресурсы (aapt2 compile)...'
Invoke-Tool -Tool (Join-Path $buildTools 'aapt2.exe') -Arguments @(
  'compile', '--dir', (Join-Path $root 'res'), '-o', $resZip
)

Write-Host 'Собираю пакет (aapt2 link)...'
Invoke-Tool -Tool (Join-Path $buildTools 'aapt2.exe') -Arguments @(
  'link',
  '-o', $baseApk,
  '-I', $androidJar,
  '--manifest', (Join-Path $root 'AndroidManifest.xml'),
  '--min-sdk-version', "$minSdk",
  '--target-sdk-version', "$targetSdk",
  '--version-code', "$VersionCode",
  '--version-name', $VersionName,
  '--auto-add-overlay',
  $resZip
)

Write-Host 'Компилирую Java (javac)...'
$sources = @(Get-ChildItem (Join-Path $root 'src') -Recurse -Filter '*.java' | ForEach-Object { $_.FullName })
if ($sources.Count -eq 0) { throw 'Не найдены исходники Java' }
Invoke-Tool -Tool (Join-Path $javaHome 'bin\javac.exe') -Arguments (@(
  '-encoding', 'UTF-8', '--release', '11', '-classpath', $androidJar, '-d', $classesDir
) + $sources)

Write-Host 'Перевожу в dex (d8)...'
$classFiles = @(Get-ChildItem $classesDir -Recurse -Filter '*.class' | ForEach-Object { $_.FullName })
Invoke-Tool -Tool (Join-Path $buildTools 'd8.bat') -Arguments (@(
  '--min-api', "$minSdk", '--lib', $androidJar, '--output', $dexDir
) + $classFiles)

Write-Host 'Упаковываю assets и classes.dex...'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$dexPath = Join-Path $dexDir 'classes.dex'
if (-not (Test-Path $dexPath)) { throw 'd8 не создал classes.dex' }

# Имена внутри архива должны быть с прямыми слэшами: aapt2 -A на Windows пишет обратные.
$assetsPrefix = $assetsDir.TrimEnd('\') + '\'
$zip = [System.IO.Compression.ZipFile]::Open($baseApk, [System.IO.Compression.ZipArchiveMode]::Update)
try {
  foreach ($file in Get-ChildItem $assetsDir -Recurse -File) {
    $entryName = 'assets/' + $file.FullName.Substring($assetsPrefix.Length).Replace('\', '/')
    Add-ZipEntry -Archive $zip -EntryName $entryName -SourcePath $file.FullName
  }
  Add-ZipEntry -Archive $zip -EntryName 'classes.dex' -SourcePath $dexPath
} finally {
  $zip.Dispose()
}

Write-Host 'Выравниваю (zipalign)...'
Invoke-Tool -Tool (Join-Path $buildTools 'zipalign.exe') -Arguments @(
  '-f', '-p', '4', $baseApk, $alignedApk
)

if (-not (Test-Path $keystore)) {
  Write-Host 'Создаю ключ отладки (keytool)...'
  New-Item -ItemType Directory -Force -Path (Split-Path $keystore -Parent) | Out-Null
  Invoke-Tool -Tool (Join-Path $javaHome 'bin\keytool.exe') -Arguments @(
    '-genkeypair', '-v',
    '-keystore', $keystore,
    '-storepass', 'android',
    '-alias', 'androiddebugkey',
    '-keypass', 'android',
    '-keyalg', 'RSA',
    '-keysize', '2048',
    '-validity', '10000',
    '-dname', 'CN=Android Debug,O=Android,C=US'
  )
}

Write-Host 'Подписываю (apksigner)...'
Invoke-Tool -Tool (Join-Path $buildTools 'apksigner.bat') -Arguments @(
  'sign',
  '--ks', $keystore,
  '--ks-pass', 'pass:android',
  '--key-pass', 'pass:android',
  '--v1-signing-enabled', 'true',
  '--v2-signing-enabled', 'true',
  '--out', $finalApk,
  $alignedApk
)

Invoke-Tool -Tool (Join-Path $buildTools 'apksigner.bat') -Arguments @(
  'verify', '--print-certs', $finalApk
)

$size = [math]::Round((Get-Item $finalApk).Length / 1MB, 2)
Write-Host ''
Write-Host "Готово: $finalApk ($size МБ)"

if ($CopyTo -and (Test-Path $CopyTo)) {
  $target = Join-Path $CopyTo (Split-Path $finalApk -Leaf)
  Copy-Item $finalApk $target -Force
  Write-Host "Скопировано на рабочий стол: $target"
}
