import csv
import json
from datetime import datetime
from pathlib import Path
from scapy.all import Dot11, Dot11Beacon, Dot11Elt, sniff


CARPETA_RESULTADOS = Path("resultados")


def _extraer_info_beacon(paquete) -> dict | None:
    if not paquete.haslayer(Dot11Beacon):
        return None

    bssid = paquete[Dot11].addr2 or "Desconocido"
    try:
        stats = paquete[Dot11Beacon].network_stats()
        ssid = stats.get("ssid") or "<Red Oculta>"
        canal = str(stats.get("channel", "?"))
        cifrado = ", ".join(sorted(stats.get("crypto", {"Desconocido"})))
    except Exception:
        ssid = paquete[Dot11Elt].info.decode(errors="ignore") or "<Red Oculta>"
        canal = "?"
        cifrado = "Desconocido"

    senal = getattr(paquete, "dBm_AntSignal", "N/A")
    return {
        "bssid": bssid,
        "ssid": ssid,
        "canal": canal,
        "cifrado": cifrado,
        "senal_dbm": str(senal),
    }


def escanear_redes(interfaz: str, duracion: int = 15) -> list[dict]:
    """Escanea redes Wi-Fi cercanas escuchando tramas Beacon con Scapy."""
    redes: dict[str, dict] = {}

    def procesar(paquete):
        info = _extraer_info_beacon(paquete)
        if info and info["bssid"] not in redes:
            redes[info["bssid"]] = info

    sniff(iface=interfaz, prn=procesar, timeout=duracion, store=False)
    return list(redes.values())


def generar_escaneo_demo() -> list[dict]:
    """Datos simulados para validar tablas y reportes desde Windows."""
    return [
        {
            "bssid": "02:00:00:00:01:00",
            "ssid": "Lab_Uni_Simulada_WPA2",
            "canal": "6",
            "cifrado": "WPA2/PSK",
            "senal_dbm": "-42",
        },
        {
            "bssid": "02:00:00:00:02:00",
            "ssid": "AP_Pruebas_Abierta",
            "canal": "11",
            "cifrado": "OPN",
            "senal_dbm": "-58",
        },
        {
            "bssid": "02:00:00:00:03:00",
            "ssid": "<Red Oculta>",
            "canal": "1",
            "cifrado": "WPA2/PSK",
            "senal_dbm": "-67",
        },
    ]


def exportar_resultados(redes: list[dict], prefijo: str = "escaneo") -> tuple[Path, Path]:
    """Guarda los resultados del escaneo en formatos CSV y JSON dentro de resultados/."""
    CARPETA_RESULTADOS.mkdir(exist_ok=True)
    marca_tiempo = datetime.now().strftime("%Y%m%d_%H%M%S")

    ruta_json = CARPETA_RESULTADOS / f"{prefijo}_{marca_tiempo}.json"
    ruta_csv = CARPETA_RESULTADOS / f"{prefijo}_{marca_tiempo}.csv"

    with ruta_json.open("w", encoding="utf-8") as f_json:
        json.dump(redes, f_json, indent=2, ensure_ascii=False)

    campos = ["bssid", "ssid", "canal", "cifrado", "senal_dbm"]
    with ruta_csv.open("w", newline="", encoding="utf-8") as f_csv:
        writer = csv.DictWriter(f_csv, fieldnames=campos)
        writer.writeheader()
        writer.writerows(redes)

    return ruta_csv, ruta_json
