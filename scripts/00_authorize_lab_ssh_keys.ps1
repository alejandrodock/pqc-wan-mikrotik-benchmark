<#
.SYNOPSIS
    Autoriza la llave SSH Ed25519 del laboratorio en Debian13-PQC-Lab y MikroTik-CHR-v7
    sin problemas de comillas en PowerShell 5.1.
#>

$keyPath = "$HOME\.ssh\id_ed25519_pqclab"
$pubPath = "$keyPath.pub"
$debIp   = ($env:PQC_DEB_IP ?? "<DEBIAN_MGMT_IP>")
$chrIp   = ($env:PQC_CHR_IP ?? "<CHR_MGMT_IP>")
$rscPath = '$PSScriptRoot\..\configs\mikrotik_chr_baseline.rsc'

if (-not (Test-Path $pubPath)) {
    Write-Error "No existe $pubPath"
    exit 1
}

Write-Host "=== [1/2] Autorizando llave SSH en Debian 13 (ivan@$debIp) ===" -ForegroundColor Cyan
Write-Host "Ingresa la password local del local Debian lab user en Debian:"
Get-Content -Raw $pubPath | ssh -o StrictHostKeyChecking=accept-new "ivan@$debIp" "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && sort -u ~/.ssh/authorized_keys -o ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && echo DEBIAN_KEY_OK"

Write-Host "`n=== [2/2] Autorizando llave SSH y aplicando config base en MikroTik CHR (admin@$chrIp) ===" -ForegroundColor Cyan
Write-Host "Ingresa la password local del usuario 'admin' en MikroTik CHR (se pedira 3 veces: 2 scp + 1 ssh):"
scp -o StrictHostKeyChecking=accept-new "$pubPath" "admin@${chrIp}:/pqclab.pub"
scp -o StrictHostKeyChecking=accept-new "$rscPath" "admin@${chrIp}:/mikrotik_chr_baseline.rsc"
ssh -o StrictHostKeyChecking=accept-new "admin@$chrIp" "/user/ssh-keys/import public-key-file=pqclab.pub user=admin; /import file-name=mikrotik_chr_baseline.rsc; /ip/address/print; /system/license/print"

Write-Host "`n=== [3/3] Prueba de acceso automatico sin password ===" -ForegroundColor Green
ssh -i $keyPath -o BatchMode=yes "ivan@$debIp" "echo DEBIAN_AUTH_OK && hostname && sudo -n true && echo SUDO_OK || echo SUDO_FALTA"
ssh -i $keyPath -o BatchMode=yes "admin@$chrIp" "/system/identity/print; /system/license/print"
