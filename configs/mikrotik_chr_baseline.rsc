# ==============================================================================
# Configuracion Base — MikroTik CHR v7.26rc4 (VM 2) — Idea 1 (PQC ComMag 2027)
# Topologia verificada por MAC Hyper-V:
#   ether1 (00:15:5D:00:03:03, vSwitch-LAN): 10.10.1.1/24 <-> ns-client (10.10.1.2/24)
#   ether2 (00:15:5D:00:03:04, vSwitch-WAN): 10.20.1.1/24 <-> ns-wan    (10.20.1.2/24) -> ns-server (10.30.1.2/24)
#   ether3 (00:15:5D:00:03:05, Default Sw):  DHCP activo (<MGMT_DHCP_IP>) — SOLO gestion/WinBox/Trial P1
# ==============================================================================

/system/identity/set name=CHR-PQC-Lab

# 1. Comentarios de interfaces y direccionamiento base (idempotente)
/interface/ethernet/set [find default-name=ether1] comment="LAN-Client (vSwitch-LAN)"
/interface/ethernet/set [find default-name=ether2] comment="WAN-Netem (vSwitch-WAN)"
/interface/ethernet/set [find default-name=ether3] comment="Mgmt-DefaultSwitch (WinBox + P1 License)"

:if ([:len [/ip/address/find address="10.10.1.1/24"]] = 0) do={
    /ip/address/add address=10.10.1.1/24 interface=ether1 comment="GW-LAN"
}
:if ([:len [/ip/address/find address="10.20.1.1/24"]] = 0) do={
    /ip/address/add address=10.20.1.1/24 interface=ether2 comment="GW-WAN"
}

# 2. Ruta estatica hacia la subred del servidor NOC detras de ns-wan (idempotente)
:if ([:len [/ip/route/find dst-address="10.30.1.0/24"]] = 0) do={
    /ip/route/add dst-address=10.30.1.0/24 gateway=10.20.1.2 comment="Route-to-NOC-Server"
}

# 3. Reglas de MSS Clamping (DESHABILITADAS por defecto; activar en Experimento H4 bajo PMTU 1420/1280 B)
:if ([:len [/ip/firewall/mangle/find comment="H4-MSS-Clamp-WAN"]] = 0) do={
    /ip/firewall/mangle/add chain=forward protocol=tcp tcp-flags=syn out-interface=ether2 \
        action=change-mss new-mss=clamp-to-pmtu disabled=yes comment="H4-MSS-Clamp-WAN"
}
:if ([:len [/ip/firewall/mangle/find comment="H4-MSS-Clamp-Return"]] = 0) do={
    /ip/firewall/mangle/add chain=forward protocol=tcp tcp-flags=syn in-interface=ether2 \
        action=change-mss new-mss=clamp-to-pmtu disabled=yes comment="H4-MSS-Clamp-Return"
}

# 4. Habilitar SSH y WinBox sobre ether3 (ya activos por defecto en CHR)
/ip/service/enable ssh,winbox
