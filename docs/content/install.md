## Chocolatey Install

Installs Chocolatey needed in order to install all the other apps via terminal.

```
Set-ExecutionPolicy Bypass -Scope Process -Force; [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072; $d = Join-Path $env:ProgramData ('FWS-choco-' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $d | Out-Null; $f = Join-Path $d 'install.ps1'; try { Invoke-WebRequest -UseBasicParsing 'https://community.chocolatey.org/install.ps1' -OutFile $f; $sig = Get-AuthenticodeSignature -LiteralPath $f; if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Chocolatey Software, Inc') { Write-Host 'Invalid Chocolatey installer signature: aborted' -ForegroundColor Red } else { & $f } } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
```

The installer is saved, its Authenticode signature (Chocolatey Software, Inc) is checked, then it runs.

## Winget Update

If Winget is selected as package manager, this script will update it if it's out of date.

```
$v = winget -v; if ([version]($v.TrimStart('v')) -lt [version]'1.7.0') { Write-Output '-- - Old Winget version detected, upgrading.'; Set-Location $env:USERPROFILE; Invoke-WebRequest -Uri 'https://aka.ms/getwinget' -OutFile 'winget.msixbundle'; Add-AppPackage -ForceApplicationShutdown .\winget.msixbundle; Remove-Item .\winget.msixbundle } else { Write-Output 'Winget is already up to date, skipping upgrade.' }
```

## Installing Apps

Restarts Windows Explorer to avoid any Chocolatey bugs/errors, and proceeds to install the apps via `choco install`, with `-y --force --ignorepackageexitcodes` arguments.

```
Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue | Start-Process explorer.exe | Start-Process cmd.exe -ArgumentList '/k choco install apps -y --force --ignorepackageexitcodes"'
```
