import platform
import shutil
from scapy.all import sniff, Dot11, Dot11Beacon, Dot11Elt

redes_encontradas = {}


def procesar_paquete(paquete):
    if paquete.haslayer(Dot11Beacon):
        bssid = paquete[Dot11].addr2
        ssid = paquete[Dot11Elt].info.decode(errors="ignore") or "<Red Oculta>"
        if bssid not in redes_encontradas:
            redes_encontradas[bssid] = ssid
            print(f"[+] BSSID: {bssid}  |  SSID: {ssid}")


def escanear_wifi():
    if platform.system() != "Linux":
        print("\n[!] Estás en Windows. El menú funciona aquí para desarrollar,")
        print("    pero el escaneo real con Scapy se ejecuta dentro de Kali Linux.\n")
        return

    interfaz = input("Nombre de la interfaz en modo monitor (ej. wlan0mon): ").strip()
    tiempo = int(input("Segundos de escaneo (ej. 15): ").strip() or "15")

    print(f"\n[*] Escaneando en {interfaz} durante {tiempo}s...\n")
    redes_encontradas.clear()
    sniff(iface=interfaz, prn=procesar_paquete, timeout=tiempo, store=False)
    print(f"\n[*] Escaneo terminado. Redes detectadas: {len(redes_encontradas)}\n")


def verificar_entorno():
    print(f"\n[*] Sistema operativo actual: {platform.system()}")
    herramientas = ["aircrack-ng", "airodump-ng", "reaver", "wifite", "nmap"]
    for herramienta in herramientas:
        estado = "Instalada" if shutil.which(herramienta) else "No encontrada"
        print(f"    - {herramienta:<13}: {estado}")
    print()


def menu():
    while True:
        print("=== MI HERRAMIENTA DE AUDITORÍA WI-FI (v0.1) ===")
        print("1. Escanear redes Wi-Fi cercanas (Scapy)")
        print("2. Verificar herramientas del sistema")
        print("3. Salir")

        opcion = input("\nElige una opción: ").strip()

        if opcion == "1":
            escanear_wifi()
        elif opcion == "2":
            verificar_entorno()
        elif opcion == "3":
            print("Saliendo...")
            break
        else:
            print("Opción no válida.\n")


if __name__ == "__main__":
    menu()