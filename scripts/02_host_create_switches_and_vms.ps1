#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Paso 2 (Post-reinicio): Crea los 2 switches virtuales privados y las 2 VMs headless (Debian 13 + MikroTik CHR v7).
.DESCRIPTION
    Presupuesto optimizado para laptop con 9.88 GB RAM totales:
      - VM 1: Debian13-PQC-Lab (Gen 2, 2048 MB RAM fija, 2 vCPU, 12 GB VHDX, UEFI MicrosoftUEFICertificateAuthority)
      - VM 2: MikroTik-CHR-v7  (Gen 1,  256 MB RAM fija, 1 vCPU, disco CHR .vhdx oficial)
    Switches virtuales:
      - vSwitch-LAN (Private): Debian eth1 <-> MikroTik ether1 (10.10.1.0/24)
      - vSwitch-WAN (Private): MikroTik ether2 <-> Debian eth2 (10.20.1.0/24)
      - Default Switch (NAT):  Gestion/Internet (apt en Debian, WinBox + activacion Trial P1 en MikroTik ether3)
.PARAMETER MikroTikVersion
    '7.26rc4' (por defecto, testing con mejoras IPsec/PPK) o '7.25.3' (stable).
#>

param(
    [ValidateSet('7.26rc4', '7.25.3')]
    [string]$MikroTikVersion = '7.26rc4'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module Hyper-V -ErrorAction Stop

$vmRoot    = ($env:PQC_VM_ROOT ?? ".\vms")
$debIso    = "$vmRoot\isos\debian-13.8.0-amd64-netinst.iso"
$chrSrc    = "$vmRoot\isos\chr-$MikroTikVersion-extracted\chr-$MikroTikVersion.vhdx"
$debDir    = "$vmRoot\debian13_pqc_lab"
$chrDir    = "$vmRoot\mikrotik_chr"
$debVhdx   = "$debDir\Debian13-PQC-Lab.vhdx"
$chrVhdx   = "$chrDir\MikroTik-CHR-$MikroTikVersion.vhdx"

# 1. Verificar archivos descargados
foreach ($path in @($debIso, $chrSrc)) {
    if (-not (Test-Path $path)) {
        throw "Archivo requerido no encontrado: $path"
    }
}
New-Item -ItemType Directory -Force -Path $debDir, $chrDir | Out-Null

# 2. Verificar/Crear Virtual Switches privados (idempotente)
Write-Host "=== [1/3] Configurando Virtual Switches en Hyper-V ===" -ForegroundColor Cyan
foreach ($sw in @('vSwitch-LAN', 'vSwitch-WAN')) {
    if (-not (Get-VMSwitch -Name $sw -ErrorAction SilentlyContinue)) {
        New-VMSwitch -Name $sw -SwitchType Private | Out-Null
        Write-Host "Creado switch privado: $sw" -ForegroundColor Green
    } else {
        Write-Host "Switch ya existe: $sw" -ForegroundColor DarkGray
    }
}
$defaultSw = Get-VMSwitch -Name 'Default Switch' -ErrorAction SilentlyContinue
if (-not $defaultSw) {
    Write-Warning "'Default Switch' no encontrado. Verifica el servicio Hyper-V Host Compute / NAT."
}

# 3. Crear VM 1: Debian13-PQC-Lab (Generation 2 — UEFI Linux)
Write-Host "`n=== [2/3] Creando VM 1: Debian13-PQC-Lab (Gen 2, 2 GB RAM fija, 2 vCPU) ===" -ForegroundColor Cyan
$vmDeb = 'Debian13-PQC-Lab'
if (-not (Get-VM -Name $vmDeb -ErrorAction SilentlyContinue)) {
    New-VM -Name $vmDeb `
           -Generation 2 `
           -MemoryStartupBytes 2GB `
           -NewVHDPath $debVhdx `
           -NewVHDSizeBytes 12GB `
           -Path $debDir `
           -SwitchName 'Default Switch' | Out-Null

    # Memoria fija (sin dynamic ballooning para evitar jitter) y sin checkpoints automaticos
    Set-VMMemory -VMName $vmDeb -DynamicMemoryEnabled $false
    Set-VMProcessor -VMName $vmDeb -Count 2
    Set-VM -VMName $vmDeb -AutomaticCheckpointsEnabled $false -CheckpointType ProductionOnly

    # CRITICO: Debian 13 en Gen 2 requiere plantilla UEFI MicrosoftUEFICertificateAuthority
    Set-VMFirmware -VMName $vmDeb -EnableSecureBoot On -SecureBootTemplate 'MicrosoftUEFICertificateAuthority'

    # Renombrar NIC 1 (Gestion/apt) y agregar NIC 2 (LAN) + NIC 3 (WAN) con MAC Spoofing para netns/Docker
    Rename-VMNetworkAdapter -VMName $vmDeb -Name 'Network Adapter' -NewName 'NIC-Mgmt' -ErrorAction SilentlyContinue
    Add-VMNetworkAdapter -VMName $vmDeb -Name 'NIC-LAN' -SwitchName 'vSwitch-LAN'
    Add-VMNetworkAdapter -VMName $vmDeb -Name 'NIC-WAN' -SwitchName 'vSwitch-WAN'
    Set-VMNetworkAdapter -VMName $vmDeb -Name 'NIC-LAN' -MacAddressSpoofing On
    Set-VMNetworkAdapter -VMName $vmDeb -Name 'NIC-WAN' -MacAddressSpoofing On

    # Montar ISO Debian 13.8.0 y fijar como primer dispositivo de arranque
    $dvd = Add-VMDvdDrive -VMName $vmDeb -Path $debIso -Passthru
    Set-VMFirmware -VMName $vmDeb -FirstBootDevice $dvd

    Write-Host "OK: VM '$vmDeb' creada y lista para instalar Debian 13.8.0 (sin entorno grafico)." -ForegroundColor Green
} else {
    Write-Host "VM '$vmDeb' ya existe; se omite recreacion." -ForegroundColor DarkGray
}

# 4. Crear VM 2: MikroTik-CHR-v7 (Generation 1 — BIOS/MBR requerido por CHR .vhdx)
Write-Host "`n=== [3/3] Creando VM 2: MikroTik-CHR-v7 (Gen 1, 256 MB RAM fija, 1 vCPU) ===" -ForegroundColor Cyan
$vmChr = 'MikroTik-CHR-v7'
if (-not (Get-VM -Name $vmChr -ErrorAction SilentlyContinue)) {
    if (-not (Test-Path $chrVhdx)) {
        Copy-Item -Path $chrSrc -Destination $chrVhdx -Force
        Write-Host "Copiado disco de trabajo CHR: $chrVhdx"
    }

    New-VM -Name $vmChr `
           -Generation 1 `
           -MemoryStartupBytes 256MB `
           -VHDPath $chrVhdx `
           -Path $chrDir `
           -SwitchName 'vSwitch-LAN' | Out-Null

    Set-VMMemory -VMName $vmChr -DynamicMemoryEnabled $false
    Set-VMProcessor -VMName $vmChr -Count 1
    Set-VM -VMName $vmChr -AutomaticCheckpointsEnabled $false -CheckpointType ProductionOnly

    # Orden exacto de interfaces MikroTik: ether1 = LAN, ether2 = WAN, ether3 = Mgmt (WinBox + Trial P1)
    Rename-VMNetworkAdapter -VMName $vmChr -Name 'Network Adapter' -NewName 'ether1-LAN' -ErrorAction SilentlyContinue
    Add-VMNetworkAdapter -VMName $vmChr -Name 'ether2-WAN' -SwitchName 'vSwitch-WAN'
    Add-VMNetworkAdapter -VMName $vmChr -Name 'ether3-Mgmt' -SwitchName 'Default Switch'

    Write-Host "OK: VM '$vmChr' creada ($MikroTikVersion)." -ForegroundColor Green
} else {
    Write-Host "VM '$vmChr' ya existe; se omite recreacion." -ForegroundColor DarkGray
}

Write-Host "`n=== RESUMEN FINAL DE VMs Y ADAPTADORES ===" -ForegroundColor Yellow
Get-VM -Name $vmDeb, $vmChr | Select-Object Name, Generation, State, ProcessorCount, @{N='RAM_MB';E={[int]($_.MemoryStartup/1MB)}} | Format-Table -AutoSize
Get-VMNetworkAdapter -VMName $vmDeb, $vmChr | Select-Object VMName, Name, SwitchName, MacAddressSpoofing | Format-Table -AutoSize

Write-Host "SIGUIENTES PASOS:" -ForegroundColor Yellow
Write-Host "1. Abre 'Administrador de Hyper-V' (virtmgmt.msc)."
Write-Host "2. Inicia '$vmDeb' e instala Debian 13 SIN entorno de escritorio (marca SOLO 'SSH server' y 'standard system utilities')."
Write-Host "3. Inicia '$vmChr' (usuario: admin, sin password inicial), activa la licencia Trial P1 (60 dias) con tu cuenta mikrotik.com:"
Write-Host "   /system/license/renew level=p1 account=<TU_USUARIO> password=<TU_PASSWORD>"
Write-Host "4. Importa 'configs/mikrotik_chr_baseline.rsc' en CHR y ejecuta 'scripts/03_linux_provision_pqc_lab.sh' en Debian 13."
