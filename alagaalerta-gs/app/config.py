"""Configurações do AlagaAlerta, lidas das variáveis de ambiente (.env)."""
from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

from cryptography.fernet import Fernet

try:  # o .env é opcional
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

RAIZ = Path(__file__).resolve().parent.parent
PASTA_DADOS = Path(os.getenv("ALAGA_PASTA_DADOS", RAIZ / "dados"))
PASTA_LOGS = Path(os.getenv("ALAGA_PASTA_LOGS", RAIZ / "logs"))

CAMINHO_DB = Path(os.getenv("ALAGA_DB", PASTA_DADOS / "alagaalerta.db"))
ARQUIVO_LOG = PASTA_LOGS / "alagaalerta.log"

# --- IA (Gemini) -----------------------------------------------------------
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
if GEMINI_API_KEY.startswith("cole_"):  # valor de exemplo do .env.example
    GEMINI_API_KEY = ""
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash").strip()
GEMINI_MODEL_RESERVA = os.getenv("GEMINI_MODEL_RESERVA", "gemini-3.5-flash-lite").strip()
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{modelo}:generateContent"
PUBLICO_ALVO = os.getenv("ALAGA_PUBLICO_ALVO", "um cidadão leigo de 60 anos")

# Em testes a tradução roda na hora (sem a thread de fundo).
TRADUCAO_SINCRONA = os.getenv("ALAGA_TRADUCAO_SINCRONA", "0") == "1"

# Modo demonstração: habilita o botão "limpar painel" do dashboard.
MODO_DEMO = os.getenv("ALAGA_MODO_DEMO", "1") == "1"

# Protege também o print() (equivalente ao console.log do JavaScript).
PROTEGER_PRINT = os.getenv("ALAGA_PROTEGER_PRINT", "1") == "1"

SESSAO_HORAS = 8


def _carregar_segredos() -> tuple[bytes, bytes]:
    """Chave Fernet (criptografia) e segredo HMAC (busca por CPF).

    Em produção as duas vêm de variáveis de ambiente / cofre de segredos.
    Em desenvolvimento, se não existirem, são geradas uma vez e guardadas
    em dados/segredos.json (arquivo ignorado pelo git).
    """
    chave = os.getenv("ALAGA_CHAVE_FERNET")
    hmac_ = os.getenv("ALAGA_SEGREDO_HMAC")
    if chave and hmac_:
        return chave.encode(), hmac_.encode()

    PASTA_DADOS.mkdir(parents=True, exist_ok=True)
    arquivo = PASTA_DADOS / "segredos.json"
    if arquivo.exists():
        dados = json.loads(arquivo.read_text())
    else:
        dados = {
            "fernet": Fernet.generate_key().decode(),
            "hmac": secrets.token_hex(32),
        }
        arquivo.write_text(json.dumps(dados, indent=2))
    return dados["fernet"].encode(), dados["hmac"].encode()


CHAVE_FERNET, SEGREDO_HMAC = _carregar_segredos()
