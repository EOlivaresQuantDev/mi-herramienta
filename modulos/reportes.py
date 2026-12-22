import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

CARPETA_RESULTADOS = Path("resultados")


def _asegurar_carpeta() -> Path:
    CARPETA_RESULTADOS.mkdir(parents=True, exist_ok=True)
    return CARPETA_RESULTADOS


def _timestamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def exportar_escaneo(redes: Dict[str, Dict[str, Any]], interfaz: str) -> Dict[str, str]:
    """Exporta las redes detectadas a JSON, CSV y un resumen Markdown."""
    carpeta = _asegurar_carpeta()
    ts = _timestamp()
    base = carpeta / f"escaneo_{ts}"

    lista_redes = sorted(
        redes.values(),
        key=lambda r: (r["riesgo_orden"], -(r["senal_num"] if r["senal_num"] is not None else -999)),
    )

    # 1. JSON
    ruta_json = f"{base}.json"
    payload = {
        "fecha": datetime.now().isoformat(timespec="seconds"),
        "interfaz": interfaz,
        "total_redes": len(lista_redes),
        "redes": [
            {k: v for k, v in r.items() if k not in ("riesgo_orden", "senal_num")}
            for r in lista_redes
        ],
    }
    with open(ruta_json, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    # 2. CSV
    ruta_csv = f"{base}.csv"
    campos = ["bssid", "ssid", "canal", "senal", "cifrado", "riesgo", "beacons"]
    with open(ruta_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=campos)
        writer.writeheader()
        for r in lista_redes:
            writer.writerow({c: r[c] for c in campos})

    # 3. Reporte Markdown para laboratorio
    ruta_md = f"{base}.md"
    conteo_riesgo = {"CRÍTICO": 0, "ALTO": 0, "MODERADO": 0, "BAJO": 0}
    for r in lista_redes:
        conteo_riesgo[r["riesgo"]] = conteo_riesgo.get(r["riesgo"], 0) + 1

    lineas = [
        "# Reporte de Auditoría Wi-Fi",
        "",
        f"- **Fecha:** {payload['fecha']}",
        f"- **Interfaz utilizada:** `{interfaz}`",
        f"- **Total de redes detectadas:** {len(lista_redes)}",
        f"- **Resumen de riesgo:** Crítico: {conteo_riesgo['CRÍTICO']} | "
        f"Alto: {conteo_riesgo['ALTO']} | Moderado: {conteo_riesgo['MODERADO']} | "
        f"Bajo: {conteo_riesgo['BAJO']}",
        "",
        "## Redes Detectadas",
        "",
        "| BSSID | SSID | Canal | Señal | Cifrado | Riesgo | Beacons |",
        "|---|---|---:|---:|---|---|---:|",
    ]
    for r in lista_redes:
        lineas.append(
            f"| `{r['bssid']}` | {r['ssid']} | {r['canal']} | {r['senal']} | "
            f"{r['cifrado']} | **{r['riesgo']}** | {r['beacons']} |"
        )

    with open(ruta_md, "w", encoding="utf-8") as f:
        f.write("\n".join(lineas) + "\n")

    return {"json": ruta_json, "csv": ruta_csv, "md": ruta_md}


def exportar_alertas(eventos: List[Dict[str, Any]], interfaz: str) -> Dict[str, str]:
    """Exporta alertas del detector Deauth / Disas a JSON y CSV."""
    carpeta = _asegurar_carpeta()
    ts = _timestamp()
    base = carpeta / f"alertas_deauth_{ts}"

    ruta_json = f"{base}.json"
    with open(ruta_json, "w", encoding="utf-8") as f:
        json.dump(
            {
                "fecha": datetime.now().isoformat(timespec="seconds"),
                "interfaz": interfaz,
                "total_eventos": len(eventos),
                "eventos": eventos,
            },
            f,
            indent=2,
            ensure_ascii=False,
        )

    ruta_csv = f"{base}.csv"
    campos = ["hora", "tipo", "origen", "destino", "bssid", "razon", "paquetes", "severidad"]
    with open(ruta_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=campos)
        writer.writeheader()
        for ev in eventos:
            writer.writerow({c: ev.get(c, "") for c in campos})

    return {"json": ruta_json, "csv": ruta_csv}