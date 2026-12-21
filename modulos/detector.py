from datetime import datetime
from scapy.all import Dot11, Dot11Deauth, Dot11Disas, sniff


def monitorear_deauth(
    interfaz: str,
    duracion: int = 30,
    umbral_alerta: int = 5,
    on_evento=None,
) -> dict:
    """Escucha tramas Deauth/Disas para detectar ataques de denegación Wi-Fi."""
    eventos: list[dict] = []
    conteo_por_origen: dict[str, int] = {}

    def procesar(paquete):
        if paquete.haslayer(Dot11Deauth) or paquete.haslayer(Dot11Disas):
            tipo = "Deauth" if paquete.haslayer(Dot11Deauth) else "Disas"
            capa = paquete[Dot11Deauth] if tipo == "Deauth" else paquete[Dot11Disas]

            origen = paquete[Dot11].addr2 or "Desconocido"
            destino = paquete[Dot11].addr1 or "Broadcast"
            bssid = paquete[Dot11].addr3 or "Desconocido"
            razon = getattr(capa, "reason", "N/A")

            conteo_por_origen[origen] = conteo_por_origen.get(origen, 0) + 1
            conteo = conteo_por_origen[origen]

            evento = {
                "hora": datetime.now().strftime("%H:%M:%S"),
                "tipo": tipo,
                "origen": origen,
                "destino": destino,
                "bssid": bssid,
                "razon": str(razon),
                "conteo_origen": conteo,
                "alerta_critica": conteo >= umbral_alerta,
            }
            eventos.append(evento)

            if on_evento:
                on_evento(evento)

    sniff(iface=interfaz, prn=procesar, timeout=duracion, store=False)

    return {
        "total_paquetes": len(eventos),
        "origenes_detectados": conteo_por_origen,
        "ataque_probable": any(c >= umbral_alerta for c in conteo_por_origen.values()),
        "eventos": eventos,
    }
