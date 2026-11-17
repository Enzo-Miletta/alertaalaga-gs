"""Confere se a chave e o modelo do Gemini (arquivo .env) estão funcionando.

Uso: python scripts/testar_gemini.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import config  # noqa: E402
from app.ia.tradutor import chamar_gemini  # noqa: E402

if not config.GEMINI_API_KEY:
    print("GEMINI_API_KEY vazia. Crie a chave em https://aistudio.google.com/apikey e coloque no .env")
    raise SystemExit(1)

print(f"Modelo principal: {config.GEMINI_MODEL} | reserva: {config.GEMINI_MODEL_RESERVA}")
prompt = ("Traduza a falha técnica 'Vazamento de PII bloqueado no módulo de saúde' "
          "para um cidadão leigo de 60 anos, em 2 frases.")
try:
    print("Resposta:", chamar_gemini(prompt))
except Exception as erro:
    print("Falhou:", erro)
    print("Dica: confira a chave e o nome do modelo em https://ai.google.dev/gemini-api/docs/models")
    raise SystemExit(1)
