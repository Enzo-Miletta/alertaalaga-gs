import os
import sys
import tempfile
from pathlib import Path

# Configuração de teste ANTES de importar o app
_TMP = Path(tempfile.mkdtemp(prefix="alagaalerta-testes-"))
os.environ.update({
    "ALAGA_PASTA_DADOS": str(_TMP),
    "ALAGA_PASTA_LOGS": str(_TMP),
    "ALAGA_TRADUCAO_SINCRONA": "1",   # traduz na hora, sem thread de fundo
    "ALAGA_PROTEGER_PRINT": "0",      # o pytest captura o stdout; o print é testado à parte
    "GEMINI_API_KEY": "",             # testes nunca chamam a API real
})
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import config, db  # noqa: E402
from app.ia import tradutor  # noqa: E402
from app.main import app  # noqa: E402
from app.taint.registro import registro  # noqa: E402

MORADOR = {
    "nome": "Maria Aparecida da Silva",
    "cpf": "529.982.247-25",
    "email": "maria.aparecida@exemplo.com.br",
    "telefone": "(11) 98765-4321",
    "senha": "Segredo@2026",
    "bairro": "Jardim Pantanal",
    "cep": "08150-000",
    "condicao_saude": "Usa oxigênio em casa",
}


@pytest.fixture
def cliente(tmp_path, monkeypatch):
    db.configurar(tmp_path / "teste.db")
    registro.limpar()
    tradutor._cache.clear()
    monkeypatch.setattr(config, "GEMINI_API_KEY", "")
    with TestClient(app) as c:
        yield c


@pytest.fixture
def morador(cliente):
    r = cliente.post("/api/cidadaos", json=MORADOR)
    assert r.status_code == 201, r.text
    return {**MORADOR, "id": r.json()["id"]}


def arquivo_log() -> Path:
    for h in __import__("logging").getLogger().handlers:
        if getattr(h, "_alaga", False) and hasattr(h, "baseFilename"):
            h.flush()
            return Path(h.baseFilename)
    raise RuntimeError("handler de arquivo não encontrado")
