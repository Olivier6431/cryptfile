#Requires -Version 7
<#
.SYNOPSIS
Écrit les licences des bibliothèques et des polices contenues dans le programme.

.DESCRIPTION
Ces licences demandent d'accompagner toute copie du programme. Un même texte n'est
écrit qu'une fois, avec le nom de toutes les bibliothèques concernées.
#>
param([Parameter(Mandatory)] [string] $Target)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

# `cargo tree` ne garde que les bibliothèques réellement utilisées sur ce système.
$used = cargo tree --locked -e normal --target $Target --prefix none --format '{p}' |
    ForEach-Object { ($_ -split ' ')[0, 1] -join ' ' } | Sort-Object -Unique
$packages = (cargo metadata --locked --format-version 1 --filter-platform $Target | ConvertFrom-Json).packages |
    Where-Object { $_.source -and "$($_.name) v$($_.version)" -in $used } | Sort-Object name, version

$texts = [ordered]@{}
$missing = @()
'BIBLIOTHÈQUES ET POLICES CONTENUES DANS CRYPTFILE'
''
'cryptfile est sous licence GPL-3.0-or-later (voir LICENCE.txt). Il contient aussi la'
'bibliothèque standard de Rust (MIT OR Apache-2.0, https://www.rust-lang.org) et :'
''
foreach ($package in $packages) {
    $name = "$($package.name) $($package.version)"
    "- $name ($($package.license ?? 'voir son texte')) $($package.repository)"
    $folder = Split-Path $package.manifest_path
    $files = Get-ChildItem $folder -Recurse -File | Where-Object {
        $_.Name -match '^(licen[sc]e|copying|copyright|notice|unlicense)' -and $_.Extension -ne '.rs' -or
        ($_.Directory.Name -eq 'fonts' -and $_.Extension -eq '.txt')
    }
    if (-not $files) { $missing += "- $name : $($package.authors -join ', ')" }
    foreach ($file in $files) {
        $text = (Get-Content $file -Raw).Trim() -replace "`r`n", "`n"
        $texts[$text] = @($texts[$text]) + $name | Where-Object { $_ } | Select-Object -Unique
    }
}
''
'Ces bibliothèques ne fournissent pas leur texte de licence. Leurs auteurs sont :'
''
$missing
foreach ($text in $texts.Keys) {
    ''
    '=' * 80
    "Concerne : $($texts[$text] -join ', ')"
    '=' * 80
    ''
    $text
}
