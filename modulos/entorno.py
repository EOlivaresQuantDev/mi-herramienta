import os
import platform
import re
import shutil
import subprocess
from typing import Dict, List, Tuple

HERRAMIENTAS_REQUERIDAS = [
    "aircrack-ng",
    "airodump-ng",
    "airmon-ng",
    "reaver",
    "wifite",
    "nmap",
    "iw",
]


def es_linux() -> bool:
    return platform.system().lower() == "linux"


def es_root() -> bool:
    if not es_linux():
        return False
    return os.geteuid() == 0


def verificar_herramientas() -> Dict[str, bool]:
    return {cmd: shutil.which(cmd) is not None for cmd in HERRAMIENTAS_REQUERIDAS}


def listar_interfaces_wifi() -> List[Dict[str, str]]:
    """Lista interfaces Wi-Fi y su modo actual usando 'iw dev'."""
    if not es_linux() or shutil.which("iw") is None:
        return []

    try:
        res = subprocess.run(
            ["iw", "dev"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return []

    interfaces: List[Dict[str, str]] = []
    actual: Dict[str, str] = {}

    for linea in res.stdout.splitlines():
        linea = linea.strip()
        if linea.startswith("Interface "):
            if actual:
                interfaces.append(actual)
            actual = {"interfaz": linea.split()[1], "modo": "desconocido"}
        elif linea.startswith("type ") and actual:
            actual["modo"] = linea.split()[1]

    if actual:
        interfaces.append(actual)

    # Priorizar interfaces monitor al principio
    interfaces.sort(key=lambda x: (x["modo"] != "monitor", x["interfaz"]))
    return interfaces


def gestionar_modo_monitor(
    interfaz: str,
    activar: bool = True,
    matar_procesos: bool = False,
    restaurar_red: bool = False,
) -> Tuple[bool, str]:
    """Activa o desactiva el modo monitor mediante airmon-ng."""
    if not es_linux():
        return False, "Esta función requiere Linux (Kali)."
    if not es_root():
        return False, "Se requieren privilegios Root (sudo)."
    if shutil.which("airmon-ng") is None:
        return False, "No se encontró 'airmon-ng' en el sistema."

    if not re.fullmatch(r"[a-zA-Z0-9._-]+", interfaz):
        return False, f"Nombre de interfaz inválido: {interfaz}"

    salidas: List[str] = []

    if activar and matar_procesos:
        kill_res = subprocess.run(
            ["airmon-ng", "check", "kill"],
            capture_output=True,
            text=True,
            check=False,
        )
        salidas.append("[check kill]\n" + (kill_res.stdout or kill_res.stderr).strip())

    accion = "start" if activar else "stop"
    res = subprocess.run(
        ["airmon-ng", accion, interfaz],
        capture_output=True,
        text=True,
        check=False,
    )
    salida_principal = (res.stdout + "\n" + res.stderr).strip()
    salidas.append(salida_principal)

    if not activar and restaurar_red and shutil.which("systemctl"):
        net_res = subprocess.run(
            ["systemctl", "start", "NetworkManager"],
            capture_output=True,
            text=True,
            check=False,
        )
        estado_nm = "NetworkManager reiniciado." if net_res.returncode == 0 else net_res.stderr.strip()
        salidas.append(f"[NetworkManager] {estado_nm}")

    return res.returncode == 0, "\n\n".join(s for s in salidas if s)