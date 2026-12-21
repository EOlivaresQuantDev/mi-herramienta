import platform
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table

from modulos.detector import monitorear_deauth
from modulos.entorno import (
    cambiar_modo_monitor,
    es_linux,
    es_root,
    listar_interfaces_wifi,
    verificar_herramientas,
)
from modulos.escaner import (
    escanear_redes,
    exportar_resultados,
    generar_escaneo_demo,
)

console = Console()


def mostrar_banner():
    entorno = "Kali / Linux" if es_linux() else f"{platform.system()} (Modo Desarrollo)"
    permisos = "Root (sudo)" if es_root() else "Usuario estándar"
    console.print(
        Panel.fit(
            f"[bold cyan]AUDITOR WI-FI CLI v1.0[/bold cyan]\n"
            f"[dim]Entorno:[/dim] [bold]{entorno}[/bold]  |  "
            f"[dim]Privilegios:[/dim] [bold]{permisos}[/bold]\n"
            f"[yellow]Uso exclusivo en laboratorios controlados y redes autorizadas[/yellow]",
            border_style="cyan",
        )
    )


def accion_diagnostico():
    herramientas = verificar_herramientas()
    tabla = Table(title="Diagnóstico de Herramientas del Sistema", header_style="bold cyan")
    tabla.add_column("Herramienta", style="bold")
    tabla.add_column("Estado")

    for nombre, disponible in herramientas.items():
        estado = "[green]Instalada[/green]" if disponible else "[red]No encontrada[/red]"
        tabla.add_row(nombre, estado)

    console.print()
    console.print(tabla)

    if es_linux():
        interfaces = listar_interfaces_wifi()
        tabla_if = Table(title="Interfaces Wi-Fi Detectadas", header_style="bold magenta")
        tabla_if.add_column("Interfaz", style="bold")
        tabla_if.add_column("Modo Actual")

        if interfaces:
            for iface in interfaces:
                tabla_if.add_row(iface["interfaz"], iface["modo"])
        else:
            tabla_if.add_row("[yellow]Ninguna detectada[/yellow]", "-")
        console.print(tabla_if)
    else:
        console.print(
            "[dim]Nota: La detección de interfaces Wi-Fi (iw dev) se habilita al ejecutar en Kali Linux.[/dim]\n"
        )


def accion_modo_monitor():
    if not es_linux():
        console.print("\n[yellow]Esta opción requiere Kali Linux con permisos sudo.[/yellow]\n")
        return

    interfaces = listar_interfaces_wifi()
    if interfaces:
        disponibles = ", ".join(f"{i['interfaz']} ({i['modo']})" for i in interfaces)
        console.print(f"\n[cyan]Interfaces detectadas:[/cyan] {disponibles}")

    interfaz = Prompt.ask("Nombre de la interfaz (ej. wlan0 o wlan0mon)").strip()
    modo = Prompt.ask("Acción", choices=["activar", "desactivar"], default="activar")

    exito, salida = cambiar_modo_monitor(interfaz, activar=(modo == "activar"))
    color = "green" if exito else "red"
    console.print(Panel(salida or "Operación completada.", title="Salida de airmon-ng", border_style=color))


def mostrar_tabla_redes(redes: list[dict], titulo: str):
    tabla = Table(title=titulo, header_style="bold green")
    tabla.add_column("#", justify="right", style="dim")
    tabla.add_column("SSID", style="bold white")
    tabla.add_column("BSSID (MAC)", style="cyan")
    tabla.add_column("Canal", justify="center")
    tabla.add_column("Cifrado", style="yellow")
    tabla.add_column("Señal (dBm)", justify="right")

    for idx, red in enumerate(redes, start=1):
        tabla.add_row(
            str(idx),
            red["ssid"],
            red["bssid"],
            red["canal"],
            red["cifrado"],
            red["senal_dbm"],
        )

    console.print()
    console.print(tabla)


def accion_escanear():
    if not es_linux():
        console.print("\n[yellow]Estás en Windows: el escaneo real con Scapy se ejecuta en Kali Linux.[/yellow]")
        if not Confirm.ask("¿Quieres correr una simulación local para probar tablas y exportación?", default=True):
            return
        redes = generar_escaneo_demo()
        mostrar_tabla_redes(redes, "Redes Wi-Fi Detectadas (Simulación Windows)")
        prefijo = "escaneo_demo"
    else:
        if not es_root():
            console.print("\n[red]Ejecuta la herramienta con 'sudo' para capturar paquetes en Kali.[/red]\n")
            return
        interfaz = Prompt.ask("Interfaz en modo monitor", default="wlan0mon").strip()
        duracion = IntPrompt.ask("Segundos de escaneo", default=15)

        console.print(f"\n[cyan]Escaneando en {interfaz} durante {duracion}s... (Ctrl+C para detener)[/cyan]")
        try:
            redes = escanear_redes(interfaz, duracion)
        except KeyboardInterrupt:
            console.print("\n[yellow]Escaneo interrumpido por el usuario.[/yellow]\n")
            return
        except Exception as err:
            console.print(f"\n[red]Error al escanear:[/red] {err}\n")
            return

        if not redes:
            console.print("\n[yellow]No se detectaron redes durante el escaneo.[/yellow]\n")
            return

        mostrar_tabla_redes(redes, f"Redes Wi-Fi Detectadas en {interfaz}")
        prefijo = "escaneo_wifi"

    if Confirm.ask("¿Guardar reporte en CSV y JSON dentro de resultados/?", default=True):
        ruta_csv, ruta_json = exportar_resultados(redes, prefijo=prefijo)
        console.print(f"[green]Reportes guardados:[/green]\n  • {ruta_csv}\n  • {ruta_json}\n")


def accion_detector_deauth():
    if not es_linux():
        console.print("\n[yellow]El detector de ataques Deauth requiere Kali Linux con una interfaz en modo monitor.[/yellow]\n")
        return
    if not es_root():
        console.print("\n[red]Ejecuta la herramienta con 'sudo' para monitorear tráfico.[/red]\n")
        return

    interfaz = Prompt.ask("Interfaz en modo monitor", default="wlan0mon").strip()
    duracion = IntPrompt.ask("Segundos de monitoreo", default=30)
    umbral = IntPrompt.ask("Umbral de paquetes para alerta crítica", default=5)

    def imprimir_evento(ev: dict):
        etiqueta = "[bold red][ALERTA DEAUTH][/bold red]" if ev["alerta_critica"] else "[yellow][AVISO][/yellow]"
        console.print(
            f"{etiqueta} {ev['hora']} | {ev['tipo']} | Origen: {ev['origen']} -> Destino: {ev['destino']} "
            f"(BSSID: {ev['bssid']}, Razón: {ev['razon']}, Acumulado: {ev['conteo_origen']})"
        )

    console.print(f"\n[cyan]Monitoreando tramas Deauth/Disas en {interfaz} por {duracion}s...[/cyan]")
    try:
        resumen = monitorear_deauth(interfaz, duracion, umbral, on_evento=imprimir_evento)
    except KeyboardInterrupt:
        console.print("\n[yellow]Monitoreo detenido por el usuario.[/yellow]\n")
        return
    except Exception as err:
        console.print(f"\n[red]Error durante el monitoreo:[/red] {err}\n")
        return

    estado = "[bold red]POSIBLE ATAQUE DETECTADO[/bold red]" if resumen["ataque_probable"] else "[green]Sin anomalías críticas[/green]"
    console.print(
        Panel.fit(
            f"Estado: {estado}\nTotal de tramas Deauth/Disas capturadas: [bold]{resumen['total_paquetes']}[/bold]",
            title="Resumen de Monitoreo",
            border_style="red" if resumen["ataque_probable"] else "green",
        )
    )


def menu():
    mostrar_banner()
    while True:
        console.print("\n[bold cyan]Menú Principal[/bold cyan]")
        console.print("  [bold]1.[/bold] Diagnóstico del entorno e interfaces Wi-Fi")
        console.print("  [bold]2.[/bold] Activar / desactivar modo monitor (airmon-ng)")
        console.print("  [bold]3.[/bold] Escanear redes Wi-Fi y exportar reportes (Scapy)")
        console.print("  [bold]4.[/bold] Detector defensivo de ataques Deauth / Disas (Scapy)")
        console.print("  [bold]5.[/bold] Salir")

        opcion = Prompt.ask("\nElige una opción", choices=["1", "2", "3", "4", "5"], default="1")

        if opcion == "1":
            accion_diagnostico()
        elif opcion == "2":
            accion_modo_monitor()
        elif opcion == "3":
            accion_escanear()
        elif opcion == "4":
            accion_detector_deauth()
        elif opcion == "5":
            console.print("[cyan]Saliendo de Auditor Wi-Fi CLI...[/cyan]")
            break


if __name__ == "__main__":
    try:
        menu()
    except KeyboardInterrupt:
        console.print("\n[cyan]Programa cerrado por el usuario.[/cyan]")