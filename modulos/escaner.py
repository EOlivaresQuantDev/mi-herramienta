import subprocess
import threading
import time
from typing import Any, Dict, Tuple

from rich.console import Console
from rich.live import Live
from rich.table import Table
from scapy.all import Dot11, Dot11Beacon, sniff

from modulos.reportes import exportar_escaneo

CANALES_24GHZ = list(range(1, 14))

ESTILO_RIESGO = {
    "CRÍTICO": "bold red",
    "ALTO": "bold orange1",
    "MODERADO": "yellow",
    "BAJO": "bold green",
}


def _clasificar_seguridad(crypto_set: set) -> Tuple[str, str, int]:
    """Devuelve (texto_cifrado, nivel_riesgo, orden_prioridad)."""
    if not crypto_set:
        return "Desconocido", "MODERADO", 2

    texto = " / ".join(sorted(crypto_set))
    upper = texto.upper()

    if "OPN" in upper or "WEP" in upper:
        return texto, "CRÍTICO", 0
    if "WPA3" in upper or "SAE" in upper:
        return texto, "BAJO", 3
    if "WPA2" in upper:
        return texto, "MODERADO", 2
    if "WPA" in upper:
        return texto, "ALTO", 1
    return texto, "MODERADO", 2


def _saltador_canales(interfaz: str, detener: threading.Event, estado: Dict[str, Any]) -> None:
    """Rota canales 1-13 en segundo plano mientras dura el escaneo."""
    idx = 0
    while not detener.is_set():
        canal = CANALES_24GHZ[idx % len(CANALES_24GHZ)]
        estado["canal_actual"] = canal
        subprocess.run(
            ["iw", "dev", interfaz, "set", "channel", str(canal)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        idx += 1
        detener.wait(0.5)


def _construir_tabla(redes: Dict[str, Dict[str, Any]], interfaz: str, canal_actual: int, restante: int) -> Table:
    tabla = Table(
        title=f"Escáner Wi-Fi en Vivo | Interfaz: {interfaz} | Canal: {canal_actual} | Restante: {restante}s",
        show_lines=False,
    )
    tabla.add_column("BSSID", style="cyan", no_wrap=True)
    tabla.add_column("SSID", style="bold white")
    tabla.add_column("Canal", justify="center")
    tabla.add_column("Señal", justify="right")
    tabla.add_column("Cifrado")
    tabla.add_column("Riesgo", justify="center")
    tabla.add_column("Beacons", justify="right", style="dim")

    ordenadas = sorted(
        redes.values(),
        key=lambda r: (r["riesgo_orden"], -(r["senal_num"] if r["senal_num"] is not None else -999)),
    )

    if not ordenadas:
        tabla.add_row("-", "Esperando tramas Beacon...", "-", "-", "-", "-", "-")
        return tabla

    for r in ordenadas:
        estilo = ESTILO_RIESGO.get(r["riesgo"], "white")
        tabla.add_row(
            r["bssid"],
            r["ssid"],
            str(r["canal"]),
            r["senal"],
            r["cifrado"],
            f"[{estilo}]{r['riesgo']}[/{estilo}]",
            str(r["beacons"]),
        )
    return tabla


def ejecutar_escaner(console: Console, interfaz: str, duracion: int = 20) -> None:
    redes: Dict[str, Dict[str, Any]] = {}
    estado = {"canal_actual": 1}
    detener_hop = threading.Event()
    inicio = time.time()

    def procesar_paquete(pkt) -> None:
        if not pkt.haslayer(Dot11Beacon):
            return
        bssid = pkt[Dot11].addr2
        if not bssid:
            return

        try:
            stats = pkt[Dot11Beacon].network_stats()
        except Exception:
            stats = {}

        ssid = stats.get("ssid") or "<Oculta>"
        canal = stats.get("channel") or estado["canal_actual"]
        cifrado, riesgo, orden = _clasificar_seguridad(stats.get("crypto", set()))

        senal_num = getattr(pkt, "dBm_AntSignal", None)
        senal_str = f"{senal_num} dBm" if senal_num is not None else "N/A"

        if bssid not in redes:
            redes[bssid] = {
                "bssid": bssid,
                "ssid": ssid,
                "canal": canal,
                "senal": senal_str,
                "senal_num": senal_num,
                "cifrado": cifrado,
                "riesgo": riesgo,
                "riesgo_orden": orden,
                "beacons": 1,
            }
        else:
            redes[bssid]["beacons"] += 1
            if senal_num is not None:
                redes[bssid]["senal"] = senal_str
                redes[bssid]["senal_num"] = senal_num
            if redes[bssid]["ssid"] == "<Oculta>" and ssid != "<Oculta>":
                redes[bssid]["ssid"] = ssid

    hilo_canales = threading.Thread(
        target=_saltador_canales,
        args=(interfaz, detener_hop, estado),
        daemon=True,
    )
    hilo_canales.start()

    console.print(
        f"[cyan]Iniciando escaneo en [bold]{interfaz}[/bold] durante {duracion}s "
        f"(presiona Ctrl+C para detener antes y exportar)...[/cyan]\n"
    )

    try:
        with Live(
            _construir_tabla(redes, interfaz, estado["canal_actual"], duracion),
            console=console,
            refresh_per_second=4,
        ) as live:
            def callback_con_ui(pkt) -> None:
                procesar_paquete(pkt)
                restante = max(0, int(duracion - (time.time() - inicio)))
                live.update(_construir_tabla(redes, interfaz, estado["canal_actual"], restante))

            # Ejecutar sniff en ciclos cortos de 1s para refrescar el contador aunque no haya paquetes
            while time.time() - inicio < duracion:
                restante = max(0, int(duracion - (time.time() - inicio)))
                live.update(_construir_tabla(redes, interfaz, estado["canal_actual"], restante))
                sniff(iface=interfaz, prn=callback_con_ui, timeout=1, store=False)
    except KeyboardInterrupt:
        console.print("\n[yellow]Escaneo detenido manualmente por el usuario.[/yellow]")
    except Exception as exc:
        console.print(f"\n[bold red]Error durante el escaneo:[/bold red] {exc}")
    finally:
        detener_hop.set()
        hilo_canales.join(timeout=1.5)

    if redes:
        rutas = exportar_escaneo(redes, interfaz)
        console.print(f"\n[bold green]Se detectaron {len(redes)} red(es). Reportes guardados en:[/bold green]")
        console.print(f"  • JSON: [cyan]{rutas['json']}[/cyan]")
        console.print(f"  • CSV : [cyan]{rutas['csv']}[/cyan]")
        console.print(f"  • MD  : [cyan]{rutas['md']}[/cyan]")
    else:
        console.print("\n[yellow]No se capturaron tramas Beacon durante el periodo de escaneo.[/yellow]")