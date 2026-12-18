# One-line install (Windows PowerShell):
#   irm https://raw.githubusercontent.com/AmishAwasthi27/privacy-mcp/main/install.ps1 | iex
# Installs the privacy-mcp tool in its own isolated environment, then
# registers /privacy-mcp with every AI tool found on this machine.
$ErrorActionPreference = 'Stop'

$Repo = if ($env:PRIVACY_MCP_REPO) { $env:PRIVACY_MCP_REPO } else { 'https://github.com/AmishAwasthi27/privacy-mcp' }
$Src = "git+$Repo"

if (Get-Command uv -ErrorAction SilentlyContinue) {
    uv tool install --force $Src
} elseif (Get-Command pipx -ErrorAction SilentlyContinue) {
    pipx install --force $Src
} else {
    Write-Host 'Installing pipx first (py -m pip install --user pipx)...'
    py -m pip install --user pipx
    py -m pipx ensurepath
    py -m pipx install --force $Src
    $env:Path = "$env:USERPROFILE\.local\bin;$env:Path"
}

privacy-mcp install @args
