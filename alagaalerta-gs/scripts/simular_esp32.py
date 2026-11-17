"""Simula um sensor ultrassônico ESP32 enviando leituras com a água subindo.

O sensor fica preso acima do bueiro/córrego, a 200 cm do fundo, e mede a
distância até a superfície da água. Nível = 200 - distância.

Uso: python scripts/simular_esp32.py [--sensor ESP32-ROMA-01] [--url http://localhost:8000]
Sensores: ESP32-PANT-01, ESP32-ROMA-01, ESP32-POMP-01, ESP32-IPIR-01, ESP32-GLIC-01, ESP32-PRUD-01
"""
import argparse
import time

import httpx

p = argparse.ArgumentParser()
p.add_argument("--url", default="http://localhost:8000")
p.add_argument("--sensor", default="ESP32-GLIC-01")
p.add_argument("--intervalo", type=float, default=2.0)
args = p.parse_args()

for distancia in [185, 170, 155, 140, 125, 110, 100, 95]:
    r = httpx.post(f"{args.url}/api/sensores/{args.sensor}/leituras", json={"distancia_cm": distancia})
    d = r.json()
    print(f"{args.sensor}: distância {distancia} cm -> nível {d['nivel_cm']:.0f} cm  [{d['status']}]")
    time.sleep(args.intervalo)
