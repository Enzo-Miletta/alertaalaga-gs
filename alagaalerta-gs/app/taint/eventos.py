"""Eventos de segurança gerados pela camada de taint.

Cada bloqueio vira um evento com um código técnico, o sink, os TIPOS de
PII envolvidos (nunca o valor) e a cor do farol. A mensagem para o
cidadão é preenchida depois pela IA (app/ia/tradutor.py).
"""
from __future__ import annotations

import json
import queue
from typing import Iterable

from .. import config, db

# código -> (sink, farol base, descrição técnica curta usada no prompt da IA)
CATALOGO = {
    "PII_PROTEGIDA": ("entrada", "VERDE", "PII detectada na entrada e armazenada com máscara e criptografia"),
    "LOG_PII_BLOQUEADO": ("log", "AMARELO", "Vazamento de PII em log bloqueado"),
    "PRINT_PII_BLOQUEADO": ("console", "AMARELO", "Vazamento de PII no console bloqueado"),
    "ERRO_PII_SANITIZADO": ("erro", "AMARELO", "Mensagem de erro com PII sanitizada antes de aparecer na tela"),
    "DB_TAINT_BLOQUEADO": ("banco", "AMARELO", "Gravação de PII sem criptografia bloqueada"),
    "HTTP_TAINT_SINK_BLOCKED": ("http", "VERMELHO", "Acesso não autenticado a PII bloqueado"),
}

ORDEM_FAROL = {"VERDE": 0, "AMARELO": 1, "VERMELHO": 2}
# Dado sensível (saúde) ou credencial (senha) sobe o farol de AMARELO para VERMELHO.
TIPOS_CRITICOS = {"SAUDE", "SENHA", "CNS"}

fila_traducao: "queue.Queue[int]" = queue.Queue()


def calcular_farol(codigo: str, tipos: Iterable[str]) -> str:
    _, farol, _ = CATALOGO[codigo]
    if farol == "AMARELO" and TIPOS_CRITICOS & set(tipos):
        return "VERMELHO"
    return farol


def registrar_evento(
    codigo: str,
    *,
    tipos: Iterable[str],
    detalhe_tecnico: str,
    modulo: str | None = None,
    rota: str | None = None,
    cidadao_id: int | None = None,
) -> int:
    from .sinks import sanitizar  # o próprio detalhe técnico nunca leva PII

    tipos = sorted(set(tipos))
    sink, _, _ = CATALOGO[codigo]
    detalhe, _ = sanitizar(detalhe_tecnico)
    with db._lock, db.conexao() as con:
        cur = con.execute(
            "INSERT INTO eventos_seguranca (codigo, sink, modulo, rota, tipos, farol, "
            "detalhe_tecnico, cidadao_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (codigo, sink, modulo, rota, json.dumps(tipos), calcular_farol(codigo, tipos), detalhe, cidadao_id),
        )
        evento_id = cur.lastrowid

    if config.TRADUCAO_SINCRONA:
        from ..ia.tradutor import traduzir_evento

        traduzir_evento(evento_id)
    else:
        fila_traducao.put(evento_id)
    return evento_id


def _linha(e: dict) -> dict:
    e = dict(e)
    e["tipos"] = json.loads(e["tipos"])
    e["descricao_tecnica"] = CATALOGO[e["codigo"]][2]
    return e


def obter(evento_id: int) -> dict | None:
    e = db.um("SELECT * FROM eventos_seguranca WHERE id = ?", (evento_id,))
    return _linha(e) if e else None


def listar(limite: int = 30) -> list[dict]:
    linhas = db.consultar("SELECT * FROM eventos_seguranca ORDER BY id DESC LIMIT ?", (limite,))
    return [_linha(e) for e in linhas]


def resumo() -> dict:
    linhas = db.consultar(
        "SELECT farol, COUNT(*) AS total FROM eventos_seguranca "
        "WHERE criado_em >= datetime('now', 'localtime', '-1 day') GROUP BY farol"
    )
    contagem = {"VERDE": 0, "AMARELO": 0, "VERMELHO": 0}
    for linha in linhas:
        contagem[linha["farol"]] = linha["total"]
    ultimo = db.um("SELECT * FROM eventos_seguranca ORDER BY id DESC LIMIT 1")
    # Farol geral = o pior farol dos últimos 30 minutos (sem eventos: verde).
    recentes = db.consultar(
        "SELECT DISTINCT farol FROM eventos_seguranca "
        "WHERE criado_em >= datetime('now', 'localtime', '-30 minutes')"
    )
    pior = max((r["farol"] for r in recentes), key=ORDEM_FAROL.get, default="VERDE")
    return {
        "farol_geral": pior,
        "contagem_24h": contagem,
        "total_24h": sum(contagem.values()),
        "ultimo_evento": _linha(ultimo) if ultimo else None,
    }


def limpar() -> None:
    db.executar("DELETE FROM eventos_seguranca")
