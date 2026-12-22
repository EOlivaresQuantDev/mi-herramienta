from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table

from modulos.detector import ejecutar_detector
from modulos.entorno import (
    es_linux,
    es_root,
    gestionar_modo_monitor,
    listar_interfaces_wifi,
    verificar_herramientas,
)
from modulos.escaner import ejecutar_escaner

console = Console()


def mostrar_banner() -> None:
    entorno = "Kali / Linux" if es_linux() else "Windows / Otro (solo desarrollo)"
    privilegios = "[bold green]Root (sudo)[/bold green]" if es_root() else "[bold yellow]Usuario estándar[/bold yellow]"
    contenido = (
        "[bold cyan]AUDITOR WI-FI CLI v2.0[/bold cyan]\n"
        f"Entorno: {entorno}  |  Privilegios: {privilegios}\n"
        "[dim]Uso exclusivo en laboratorios controlados y redes autorizadas[/dim]"
    )
    console.print(Panel.fit(contenido, border_style="cyan"))


def mostrar_diagnostico() -> None:
    herramientas = verificar_herramientas()
    tabla_h = Table(title="Diagnóstico de Herramientas del Sistema")
    tabla_h.add_column("Herramienta", style="cyan")
    tabla_h.add_column("Estado", justify="center")

    for nombre, disponible in herramientas.items():
        estado = "[bold green]Instalada[/bold green]" if disponible else "[bold red]No encontrada[/bold red]"
        tabla_h.add_row(nombre, estado)
    console.print(tabla_h)

    interfaces = listar_interfaces_wifi()
    tabla_i = Table(title="Interfaces Wi-Fi Detectadas")
    tabla_i.add_column("Interfaz", style="cyan")
    tabla_i.add_column("Modo Actual", justify="center")

    if not interfaces:
        tabla_i.add_row("[dim]Ninguna detectada[/dim]", "-")
    else:
        for item in interfaces:
            modo = item["modo"]
            estilo = "bold green" if modo == "monitor" else "yellow"
            tabla_i.add_row(item["interfaz"], f"[{estilo}]{modo}[/{estilo}]")
    console.print(tabla_i)


def _seleccionar_interfaz(preferir_monitor: bool = False) -> str:
    interfaces = listar_interfaces_wifi()
    if interfaces:
        resumen = ", ".join(f"{i['interfaz']} ({i['modo']})" for i in interfaces)
        console.print(f"[dim]Interfaces detectadas: {resumen}[/dim]")
        candidatas = [i["interfaz"] for i in interfaces if i["modo"] == "monitor"] if preferir_monitor else []
        por_defecto = candidatas[0] if candidatas else interfaces[0]["interfaz"]
        return Prompt.ask("Nombre de la interfaz", default=por_defecto)
    return Prompt.ask("Nombre de la interfaz (ej. wlan0 o wlan0mon)")


def _validar_entorno_ejecucion() -> bool:
    if not es_linux():
        console.print("[bold yellow]Esta opción solo puede ejecutarse dentro de Kali Linux.[/bold yellow]")
        return False
    if not es_root():
        console.print("[bold red]Ejecuta la herramienta con 'sudo .venv/bin/python main.py'.[/bold red]")
        return False
    return True


def opcion_modo_monitor() -> None:
    if not _validar_entorno_ejecucion():
        return

    accion = Prompt.ask("Acción", choices=["activar", "desactivar"], default="activar")
    activar = accion == "activar"
    interfaz = _seleccionar_interfaz(preferir_monitor=not activar)

    matar_procesos = False
    restaurar_red = False

    if activar:
        matar_procesos = Confirm.ask(
            "¿Detener procesos que interfieren (airmon-ng check kill)?",
            default=False,
        )
    else:
        restaurar_red = Confirm.ask(
            "¿Reiniciar NetworkManager al desactivar?",
            default=True,
        )

    exito, salida = gestionar_modo_monitor(
        interfaz=interfaz,
        activar=activar,
        matar_procesos=matar_procesos,
        restaurar_red=restaurar_red,
    )
    estilo = "green" if exito else "red"
    console.print(Panel(salida or "Sin salida.", title="Salida de airmon-ng", border_style=estilo))


def opcion_escaner() -> None:
    if not _validar_entorno_ejecucion():
        return
    interfaz = _seleccionar_interfaz(preferir_monitor=True)
    duracion = IntPrompt.ask("Duración del escaneo en segundos", default=20)
    ejecutar_escaner(console, interfaz=interfaz, duracion=max(5, duracion))


def opcion_detector() -> None:
    if not _validar_entorno_ejecucion():
        return
    interfaz = _seleccionar_interfaz(preferir_monitor=True)
    duracion = IntPrompt.ask("Duración del monitoreo en segundos", default=30)
    umbral = IntPrompt.ask("Umbral de tramas Deauth/Disas para ALERTA", default=5)
    ejecutar_detector(console, interfaz=interfaz, duracion=max(5, duracion), umbral=max(1, umbral))


def main() -> None:
    mostrar_banner()
    while True:
        console.print("\n[bold]Menú Principal[/bold]")
        console.print("  1. Diagnóstico del entorno e interfaces Wi-Fi")
        console.print("  2. Activar / desactivar modo monitor (airmon-ng)")
        console.print("  3. Escanear redes Wi-Fi en vivo + reportes (Scapy)")
        console.print("  4. Detector defensivo de ataques Deauth / Disas (Scapy)")
        console.print("  5. Salir\n")

        opcion = Prompt.ask("Elige una opción", choices=["1", "2", "3", "4", "5"], default="1")

        if opcion == "1":
            mostrar_diagnostico()
        elif opcion == "2":
            opcion_modo_monitor()
        elif opcion == "3":
            opcion_escaner()
        elif opcion == "4":
            opcion_detector()
        elif opcion == "5":
            console.print("[cyan]Saliendo de Auditor Wi-Fi CLI v2.0...[/cyan]")
            break


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[yellow]Programa cerrado por el usuario.[/yellow]")