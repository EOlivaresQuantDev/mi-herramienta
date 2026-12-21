import os
import platform
import shutil
import subprocess


HERRAMIENTAS_BASE = [
    "aircrack-ng",
    "airodump-ng",
    "airmon-ng",
    "reaver",
    "wifite",
    "nmap",
    "iw",
]


def es_linux() -> bool:
    return platform.system() == "Linux"


def es_root() -> bool:
    if not es_linux():
        return False
    return getattr(os, "geteuid", lambda: -1)() == 0


def verificar_herramientas() -> dict[str, bool]:
    return {tool: shutil.which(tool) is not None for tool in HERRAMIENTAS_BASE}


def listar_interfaces_wifi() -> list[dict[str, str]]:
    """Lista interfaces Wi-Fi en Linux (físicas o simuladas con mac80211_hwsim)."""
    if not es_linux() or not shutil.which("iw"):
        return []

    resultado = subprocess.run(
        ["iw", "dev"], capture_output=True, text=True, check=False
    )
    if resultado.returncode != 0:
        return []

    interfaces = []
    actual = {}
    for linea in resultado.stdout.splitlines():
        texto = linea.strip()
        if texto.startswith("Interface "):
            if actual:
                interfaces.append(actual)
            actual = {"interfaz": texto.split()[1], "modo": "desconocido"}
        elif texto.startswith("type ") and actual:
            actual["modo"] = texto.split()[1]

    if actual:
        interfaces.append(actual)
    return interfaces


def cambiar_modo_monitor(interfaz: str, activar: bool = True) -> tuple[bool, str]:
    """Activa o desactiva el modo monitor usando airmon-ng en Kali Linux."""
    if not es_linux():
        return False, "Esta función solo se ejecuta dentro de Kali Linux."
    if not es_root():
        return False, "Necesitas ejecutar la herramienta con sudo para cambiar el modo monitor."
    if not shutil.which("airmon-ng"):
        return False, "No se encontró 'airmon-ng'. Instala el paquete aircrack-ng."

    accion = "start" if activar else "stop"
    resultado = subprocess.run(
        ["airmon-ng", accion, interfaz],
        capture_output=True,
        text=True,
        check=False,
    )
    salida = (resultado.stdout + "\n" + resultado.stderr).strip()
    return resultado.returncode == 0, salida

