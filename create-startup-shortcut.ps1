# Starts wallpaper-startup.bat, from the folder this script is in, every time you log in to Windows.
$Shell = New-Object -ComObject WScript.Shell
$Shortcut = $Shell.CreateShortcut((Join-Path ([Environment]::GetFolderPath('Startup')) 'ThreatMapX-Wallpaper.lnk'))
$Shortcut.TargetPath = Join-Path $PSScriptRoot 'wallpaper-startup.bat'
$Shortcut.WorkingDirectory = $PSScriptRoot
$Shortcut.WindowStyle = 7
$Shortcut.Save()
Write-Host 'Done. The wallpaper server starts at your next login.'
