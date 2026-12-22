param(
  [string]$Source = 'C:\Users\adity\Downloads\my-new-logo-promptveil.png'
)
# Regenerate extension icons, capsule logo and website favicons from the official logo.
python (Join-Path $PSScriptRoot 'make-brand-assets.py') --source $Source
