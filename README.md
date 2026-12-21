# Auditor Wi-Fi CLI (v1.0)

Herramienta modular en Python para auditoría y monitoreo defensivo de redes Wi-Fi, diseñada para prácticas académicas en entornos controlados de laboratorio (Kali Linux con interfaces simuladas `mac80211_hwsim` o adaptadores USB en modo monitor).

## Estructura del proyecto

- `main.py`: Interfaz interactiva de línea de comandos construida con `Rich`.
- `modulos/entorno.py`: Verificación de dependencias de Kali (`aircrack-ng`, `reaver`, `wifite`, `nmap`, `iw`), listado de interfaces Wi-Fi y control de modo monitor.
- `modulos/escaner.py`: Escáner pasivo de tramas Beacon con `Scapy`, modo demostración y exportación de reportes a `CSV` y `JSON`.
- `modulos/detector.py`: Monitor defensivo de tramas de desautenticación (`Deauth`) y desasociación (`Disas`).
- `resultados/`: Directorio donde se almacenan los reportes generados.

## Instalación en Kali Linux

```bash
git clone <URL_DE_TU_REPOSITORIO>
cd mi-herramienta
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt