# DSCSign installer for Windows. Run install.bat (double-click), which calls this.
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$dest = Join-Path $env:LOCALAPPDATA "DSCSign"

function Find-Python {
  foreach ($c in @(@("py", "-3"), @("python"), @("python3"))) {
    try {
      $exe = & $c[0] $c[1..9] -c "import sys; print(sys.executable if sys.version_info >= (3,10) else '')" 2>$null
      if ($LASTEXITCODE -eq 0 -and $exe) { return $exe.Trim() }
    } catch {}
  }
  return $null
}

$py = Find-Python
if (-not $py) {
  Write-Host "DSCSign needs Python 3.10 or newer."
  Write-Host "Install it from https://www.python.org/downloads/ and tick 'Add python.exe to PATH', then run install.bat again."
  Start-Process "https://www.python.org/downloads/"
  exit 1
}
Write-Host "Using $py"
if (Test-Path "$dest\venv") { Remove-Item -Recurse -Force "$dest\venv" }
New-Item -ItemType Directory -Force -Path $dest | Out-Null
& $py -m venv "$dest\venv"
& "$dest\venv\Scripts\python.exe" -m pip install -q --upgrade pip
& "$dest\venv\Scripts\python.exe" -m pip install -q "$here"

$pyw = "$dest\venv\Scripts\pythonw.exe"   # no console window
$shell = New-Object -ComObject WScript.Shell
foreach ($folder in @([Environment]::GetFolderPath("Desktop"), [Environment]::GetFolderPath("Programs"))) {
  $lnk = $shell.CreateShortcut((Join-Path $folder "DSCSign.lnk"))
  $lnk.TargetPath = $pyw
  $lnk.Arguments = "-m tokensign"
  $lnk.WorkingDirectory = $dest
  $lnk.Description = "Sign PDFs with your USB token"
  $lnk.Save()
}

# Show DSCSign in the "Open with" menu for PDFs (current user only, no admin needed).
$cls = "HKCU:\Software\Classes"
New-Item -Force -Path "$cls\DSCSign.PDF\shell\open\command" | Out-Null
Set-ItemProperty -Path "$cls\DSCSign.PDF" -Name "(default)" -Value "PDF document"
Set-ItemProperty -Path "$cls\DSCSign.PDF\shell\open\command" -Name "(default)" -Value "`"$pyw`" -m tokensign `"%1`""
New-Item -Force -Path "$cls\.pdf\OpenWithProgids" | Out-Null
New-ItemProperty -Force -Path "$cls\.pdf\OpenWithProgids" -Name "DSCSign.PDF" -Value ([byte[]]@()) -PropertyType None | Out-Null

Write-Host ""
Write-Host "Installed. Open DSCSign from the Desktop or Start menu,"
Write-Host "or right-click a PDF > Open with > DSCSign."
Write-Host ""
Write-Host "Token drivers found on this computer:"
& "$dest\venv\Scripts\dscsign.exe" libs
