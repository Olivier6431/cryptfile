#Requires -Version 7
<#
.SYNOPSIS
Fabrique les versions portables (Windows, Linux) et l'installeur Windows.

.DESCRIPTION
Les fichiers sont créés dans target/dist, et rien n'est publié. Voir distribution.md.
#>
param(
    # Ne fabrique que les paquets Windows : zig et cargo-zigbuild deviennent inutiles.
    [switch] $SkipLinux
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$Root = Split-Path $PSScriptRoot
$Dist = Join-Path $Root 'target/dist'
$Work = Join-Path $Root 'target/packages'
$Windows = 'x86_64-pc-windows-msvc'
$Linux = 'x86_64-unknown-linux-gnu'
# Plus ancienne glibc acceptée : Debian 11, Ubuntu 20.04 et plus récents.
$Glibc = '2.31'

function Find-InnoSetup {
    $places = "$env:LOCALAPPDATA\Programs", ${env:ProgramFiles(x86)}, $env:ProgramFiles
    $found = $places | ForEach-Object { "$_\Inno Setup 6\ISCC.exe" } | Where-Object { Test-Path $_ }
    if (-not $found) { throw 'Inno Setup 6 est introuvable. Voir distribution.md.' }
    @($found)[0]
}

# Compile pour $Target et rend le chemin du programme. Les chemins de ce PC, qui
# contiennent le nom de l'utilisateur, sont remplacés par des noms neutres.
function Build-Program([string] $Target, [string] $Command, [string] $Suffix, [string] $File) {
    $cargoHome = $env:CARGO_HOME ?? (Join-Path $HOME '.cargo')
    $hidden = [ordered]@{ $Root = 'cryptfile'; $cargoHome = 'cargo'; "$(rustc --print sysroot)" = 'rust' }
    $flags = $hidden.GetEnumerator() | ForEach-Object { "'--remap-path-prefix=$($_.Key)=$($_.Value)'" }
    $env:CARGO_PROFILE_RELEASE_STRIP = 'symbols'
    cargo $Command --release --locked --target "$Target$Suffix" --target-dir $Work `
        --config "target.$Target.rustflags=[$($flags -join ',')]" | Out-Host
    $program = Join-Path $Work "$Target/release/$File"
    Assert-Shareable $program
    $program
}

# Refuse un programme qui révèle le nom de l'utilisateur ou qui dépend de Visual C++.
function Assert-Shareable([string] $Program) {
    $text = [Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes($Program))
    foreach ($forbidden in $HOME, $HOME.Replace('\', '/'), 'vcruntime140') {
        if ($text.Contains($forbidden, 'OrdinalIgnoreCase')) {
            throw "$Program contient « $forbidden » : il ne doit pas être distribué."
        }
    }
}

# Réunit dans un dossier le programme et les documents qui l'accompagnent.
function New-Folder([string] $Target, [string] $Program) {
    $folder = Join-Path $Work "$Target/cryptfile-$Version"
    if (Test-Path $folder) { Remove-Item $folder -Recurse }
    New-Item $folder -ItemType Directory | Out-Null
    Copy-Item $Program $folder
    Copy-Item (Join-Path $Root 'LICENSE') (Join-Path $folder 'LICENCE.txt')
    (Get-Content (Join-Path $PSScriptRoot 'LISEZMOI.txt') -Raw).
        Replace('{version}', $Version).Replace('{source}', $Source) |
        Set-Content (Join-Path $folder 'LISEZMOI.txt') -NoNewline
    & (Join-Path $PSScriptRoot 'licences.ps1') -Target $Target |
        Set-Content (Join-Path $folder 'LICENCES-TIERCES.txt')
    $folder
}

# Archive pour Linux. Windows ne connaît pas le droit d'exécution : il est fixé ici.
function New-TarGz([string] $Folder, [string] $Archive) {
    $level = [IO.Compression.CompressionLevel]::SmallestSize
    $gzip = [IO.Compression.GZipStream]::new([IO.File]::Create($Archive), $level)
    $tar = [Formats.Tar.TarWriter]::new($gzip)
    try {
        foreach ($file in Get-ChildItem $Folder -File) {
            $name = "$(Split-Path $Folder -Leaf)/$($file.Name)"
            $entry = [Formats.Tar.PaxTarEntry]::new([Formats.Tar.TarEntryType]::RegularFile, $name)
            $entry.Mode = $file.Name -eq 'cryptfile' ? 493 : 420 # 755 et 644 en octal
            $entry.DataStream = [IO.File]::OpenRead($file.FullName)
            $tar.WriteEntry($entry)
            $entry.DataStream.Dispose()
        }
    } finally {
        $tar.Dispose()
        $gzip.Dispose()
    }
}

Push-Location $Root
try {
    $inno = Find-InnoSetup
    $Version = (cargo metadata --no-deps --format-version 1 --locked | ConvertFrom-Json).packages[0].version
    # La GPL demande d'indiquer le code source exact du programme fourni.
    $Source = "https://github.com/Olivier6431/cryptfile/tree/$(git rev-parse HEAD)"
    if (git status --porcelain) {
        Write-Warning 'Des fichiers ne sont pas commités : ne distribuez pas ces paquets.'
        $Source += "`r`n(avec des modifications non publiées : paquet d'essai, à ne pas distribuer)"
    }
    New-Item $Dist -ItemType Directory -Force | Out-Null
    Get-ChildItem $Dist -File | Where-Object Name -Match '^(cryptfile-|SHA256SUMS)' | Remove-Item

    $folder = New-Folder $Windows (Build-Program $Windows 'build' '' 'cryptfile.exe')
    # Un seul fichier à télécharger et à ouvrir. Ses licences sont fournies à côté.
    Copy-Item (Join-Path $folder 'cryptfile.exe') (Join-Path $Dist "cryptfile-$Version-windows-x64-portable.exe")
    Copy-Item (Join-Path $folder 'LICENCES-TIERCES.txt') (Join-Path $Dist "cryptfile-$Version-windows-x64-licences.txt")
    & $inno /Qp "/DVersion=$Version" "/DSource=$folder" "/O$Dist" (Join-Path $PSScriptRoot 'cryptfile.iss') | Out-Host

    if (-not $SkipLinux) {
        $folder = New-Folder $Linux (Build-Program $Linux 'zigbuild' ".$Glibc" 'cryptfile')
        New-TarGz $folder (Join-Path $Dist "cryptfile-$Version-linux-x64-portable.tar.gz")
    }

    # Fins de ligne de Linux, sinon `sha256sum -c` ne trouve pas les fichiers.
    $sums = Get-ChildItem $Dist -Filter 'cryptfile-*' | Get-FileHash -Algorithm SHA256 |
        ForEach-Object { "$($_.Hash.ToLower())  $(Split-Path $_.Path -Leaf)`n" }
    Set-Content (Join-Path $Dist 'SHA256SUMS.txt') (-join $sums) -NoNewline
    Get-ChildItem $Dist | Format-Table Name, Length
} finally {
    Pop-Location
}
