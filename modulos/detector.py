import time
from collections import defaultdict, deque
from datetime import datetime
from typing import Any, Dict, List

from rich.console import Console
from rich.live import Live
from rich.table import Table
from scapy.all import Dot11, Dot11Deauth, Dot11Disas, sniff

from modulos.reportes import exportar_alertas


def _construir_tabla_alertas(eventos: List[Dict[str, Any]], interfaz: str, umbral: int, ventana: int) -> Table:
    tabla = Table(
        title=f"Detector Defensivo Deauth / Disas | Interfaz: {interfaz} | Umbral: {umbral} pkts/{ventana}s",
    )
    tabla.add_column("Hora", style="dim", no_wrap=True)
    tabla.add_column("Tipo", justify="center")
    tabla.add_column("Origen (MAC)", style="cyan")
    tabla.add_column("Destino (MAC)", style="magenta")
    tabla.add_column("BSSID", style="white")
    tabla.add_column("Razón", justify="center")
    tabla.add_column("Pkts", justify="right")
    tabla.add_column("Severidad", justify="center")

    if not eventos:
        tabla.add_row("-", "-", "Monitoreando tráfico...", "-", "-", "-", "-", "[green]NORMAL[/green]")
        return tabla

    for ev in eventos[-15:]:
        estilo = "bold red" if ev["severidad"] == "ALERTA" else "yellow"
        tabla.add_row(
            ev["hora"],
            ev["tipo"],
            ev["origen"],
            ev["destino"],
            ev["bssid"],
            str(ev["razon"]),
            str(ev["paquetes"]),
            f"[{estilo}]{ev['severidad']}[/{estilo}]",
        )
    return tabla


def ejecutar_detector(
    console: Console,
    interfaz: str,
    duracion: int = 30,
    umbral: int = 5,
    ventana_seg: int = 10,
) -> None:
    """Monitorea tramas Deauth y Disas y alerta si se supera el umbral en la ventana de tiempo."""
    historial = defaultdict(deque)
    eventos: List[Dict[str, Any]] = []
    inicio = time.time()

    def procesar_paquete(pkt) -> None:
        if not (pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas)):
            return

        ahora = time.time()
        tipo = "Deauth" if pkt.haslayer(Dot11Deauth) else "Disas"
        capa = pkt[Dot11Deauth] if tipo == "Deauth" else pkt[Dot11Disas]

        destino = pkt[Dot11].addr1 or "desconocido"
        origen = pkt[Dot11].addr2 or "desconocido"
        bssid = pkt[Dot11].addr3 or "desconocido"
        razon = getattr(capa, "reason", "-")

        clave = (tipo, origen, destino, bssid)
        cola = historial[clave]
        cola.append(ahora)

        # Limpiar marcas fuera de la ventana deslizante
        while cola and (ahora - cola[0]) > ventana_seg:
            cola.popleft()

        total_ventana = len(cola)
        severidad = "ALERTA" if total_ventana >= umbral else "AVISO"

        eventos.append(
            {
                "hora": datetime.now().strftime("%H:%M:%S"),
                "tipo": tipo,
                "origen": origen,
                "destino": destino,
                "bssid": bssid,
                "razon": razon,
                "paquetes": total_ventana,
                "severidad": severidad,
            }
        )

    console.print(
        f"[cyan]Monitoreando tramas Deauth/Disas en [bold]{interfaz}[/bold] durante {duracion}s "
        f"(Ctrl+C para detener y guardar registro)...[/cyan]\n"
    )

    try:
        with Live(
            _construir_tabla_alertas(eventos, interfaz, umbral, ventana_seg),
            console=console,
            refresh_per_second=4,
        ) as live:
            def callback_con_ui(pkt) -> None:
                procesar_paquete(pkt)
                live.update(_construir_tabla_alertas(eventos, interfaz, umbral, ventana_seg))

            while time.time() - inicio < duracion:
                live.update(_construir_tabla_alertas(eventos, interfaz, umbral, ventana_seg))
                sniff(iface=interfaz, prn=callback_con_ui, timeout=1, store=False)
    except KeyboardInterrupt:
        console.print("\n[yellow]Detector detenido manualmente por el usuario.[/yellow]")
    except Exception as exc:
        console.print(f"\n[bold red]Error en el detector:[/bold red] {exc}")

    if eventos:
        alertas_criticas = sum(1 for e in eventos if e["severidad"] == "ALERTA")
        rutas = exportar_alertas(eventos, interfaz)
        console.print(
            f"\n[bold yellow]Se registraron {len(eventos)} trama(s) ({alertas_criticas} en nivel ALERTA).[/bold yellow]"
        )
        console.print(f"  • JSON: [cyan]{rutas['json']}[/cyan]")
        console.print(f"  • CSV : [cyan]{rutas['csv']}[/cyan]")
    else:
        console.print("\n[bold green]Sin actividad anómala: no se detectaron tramas Deauth ni Disas.[/bold green]")