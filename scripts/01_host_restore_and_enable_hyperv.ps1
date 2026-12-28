#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Paso 1 (Pre-reinicio): Crea un punto de restauracion en Windows 11 Pro y habilita Hyper-V sin reiniciar automaticamente.
.DESCRIPTION
    Parte del Protocolo Pre-Instalacion (Punto 10) — Idea 1 (PQC ComMag 2027).
    Ejecutar en PowerShell como Administrador. Tras finalizar, guarda tu trabajo y reinicia manualmente.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Write-Host "=== [1/3] Verificando estado actual de Hyper-V ===" -ForegroundColor Cyan
$hv = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All
Write-Host "Estado actual de Microsoft-Hyper-V-All: $($hv.State)"

Write-Host "`n=== [2/3] Creando Punto de Restauracion en Windows (C:) ===" -ForegroundColor Cyan
try {
    Enable-ComputerRestore -Drive "C:\" -ErrorAction SilentlyContinue
    # Permite crear punto aunque se haya creado otro en las ultimas 24h si el registro no lo restringe
    Checkpoint-Computer -Description "Pre-HyperV PQC-Lab 2026-12-26" -RestorePointType "MODIFY_SETTINGS"
    Write-Host "OK: Punto de restauracion creado exitosamente." -ForegroundColor Green
} catch {
    Write-Warning "No se pudo crear el punto de restauracion automaticamente: $($_.Exception.Message)"
    Write-Warning "Puedes crearlo manualmente en: Panel de Control -> Crear un punto de restauracion, o continuar si ya existe uno reciente."
}

Write-Host "`n=== [3/3] Habilitando Hyper-V (sin reinicio forzado) ===" -ForegroundColor Cyan
if ($hv.State -eq 'Enabled') {
    Write-Host "Hyper-V ya se encuentra habilitado." -ForegroundColor Green
} else {
    $res = Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All -NoRestart
    Write-Host "Hyper-V habilitado. Reinicio requerido: $($res.RestartNeeded)" -ForegroundColor Green
}

Write-Host "`n============================================================" -ForegroundColor Yellow
Write-Host "SIGUIENTE PASO:" -ForegroundColor Yellow
Write-Host "1. Guarda tu trabajo y REINICIA Windows manualmente."
Write-Host "2. Al volver del reinicio, abre PowerShell como Administrador y ejecuta:"
Write-Host '   & "$PSScriptRoot\02_host_create_switches_and_vms.ps1"'
Write-Host "============================================================" -ForegroundColor Yellow
