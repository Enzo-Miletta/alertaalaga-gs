"""Banco SQLite do AlagaAlerta.

Toda gravação passa por inserir(), que chama o sink do banco
(verificar_gravacao): PII só entra mascarada, criptografada ou com hash.
"""
from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from . import config
from .taint.sinks import verificar_gravacao

_lock = threading.RLock()
_caminho: Path = config.CAMINHO_DB

ESQUEMA = """
CREATE TABLE IF NOT EXISTS bairros (
    id INTEGER PRIMARY KEY,
    nome TEXT UNIQUE NOT NULL,
    zona TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pontos_risco (
    id INTEGER PRIMARY KEY,
    bairro_id INTEGER NOT NULL REFERENCES bairros(id),
    descricao TEXT NOT NULL,
    tipo TEXT NOT NULL              -- bueiro | corrego | via
);
CREATE TABLE IF NOT EXISTS sensores (
    id INTEGER PRIMARY KEY,
    codigo TEXT UNIQUE NOT NULL,     -- ex.: ESP32-PANT-01
    ponto_id INTEGER NOT NULL REFERENCES pontos_risco(id),
    altura_instalacao_cm REAL NOT NULL,   -- distância do sensor até o fundo
    limite_atencao_cm REAL NOT NULL,
    limite_critico_cm REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS leituras (
    id INTEGER PRIMARY KEY,
    sensor_id INTEGER NOT NULL REFERENCES sensores(id),
    distancia_cm REAL NOT NULL,
    nivel_cm REAL NOT NULL,
    status TEXT NOT NULL,
    criado_em TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
);
CREATE TABLE IF NOT EXISTS alertas (
    id INTEGER PRIMARY KEY,
    bairro_id INTEGER NOT NULL REFERENCES bairros(id),
    nivel TEXT NOT NULL,             -- ATENCAO | CRITICO
    origem TEXT NOT NULL,            -- sensor | relato
    mensagem TEXT NOT NULL,
    criado_em TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
);
CREATE TABLE IF NOT EXISTS cidadaos (
    id INTEGER PRIMARY KEY,
    nome_mascarado TEXT, nome_cifrado TEXT,
    cpf_mascarado TEXT, cpf_cifrado TEXT, cpf_busca TEXT UNIQUE,
    email_mascarado TEXT, email_cifrado TEXT,
    telefone_mascarado TEXT, telefone_cifrado TEXT,
    cep_mascarado TEXT, cep_cifrado TEXT,
    saude_mascarado TEXT, saude_cifrado TEXT,
    senha_hash TEXT NOT NULL,
    bairro_id INTEGER REFERENCES bairros(id),
    criado_em TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
);
CREATE TABLE IF NOT EXISTS sessoes (
    token_hash TEXT PRIMARY KEY,
    cidadao_id INTEGER NOT NULL REFERENCES cidadaos(id),
    expira_em TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS relatos (
    id INTEGER PRIMARY KEY,
    cidadao_id INTEGER REFERENCES cidadaos(id),
    bairro_id INTEGER NOT NULL REFERENCES bairros(id),
    nivel_agua TEXT NOT NULL,
    precisa_resgate INTEGER NOT NULL DEFAULT 0,
    descricao_mascarada TEXT, descricao_cifrada TEXT,
    contato_mascarado TEXT, contato_cifrado TEXT,
    saude_mascarado TEXT, saude_cifrado TEXT,
    latitude REAL, longitude REAL,
    criado_em TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
);
CREATE TABLE IF NOT EXISTS eventos_seguranca (
    id INTEGER PRIMARY KEY,
    criado_em TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    codigo TEXT NOT NULL,
    sink TEXT NOT NULL,
    modulo TEXT,
    rota TEXT,
    tipos TEXT NOT NULL,             -- JSON com os tipos de PII (nunca o valor)
    farol TEXT NOT NULL,             -- VERDE | AMARELO | VERMELHO
    detalhe_tecnico TEXT NOT NULL,
    mensagem_cidadao TEXT,
    origem_mensagem TEXT,            -- gemini | cache | offline
    cidadao_id INTEGER
);
"""

BAIRROS = [
    ("Jardim Pantanal", "Leste", "Margem do Rio Tietê", "corrego"),
    ("Jardim Romano", "Leste", "Córrego Três Pontes", "corrego"),
    ("Pompeia", "Oeste", "Av. Pompeia (baixada)", "via"),
    ("Ipiranga", "Sul", "Av. Ricardo Jafet", "via"),
    ("Glicério", "Centro", "Baixada do Glicério", "bueiro"),
    ("Vila Prudente", "Leste", "Córrego da Mooca", "corrego"),
]


def configurar(caminho: str | Path) -> None:
    """Troca o arquivo do banco (usado nos testes)."""
    global _caminho
    _caminho = Path(caminho)


@contextmanager
def conexao():
    _caminho.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(_caminho, timeout=10, check_same_thread=False)
    con.row_factory = sqlite3.Row
    try:
        yield con
        con.commit()
    finally:
        con.close()


def iniciar() -> None:
    with _lock, conexao() as con:
        con.executescript(ESQUEMA)
        if con.execute("SELECT COUNT(*) FROM bairros").fetchone()[0] == 0:
            for i, (nome, zona, ponto, tipo) in enumerate(BAIRROS, start=1):
                con.execute("INSERT INTO bairros (id, nome, zona) VALUES (?, ?, ?)", (i, nome, zona))
                con.execute(
                    "INSERT INTO pontos_risco (id, bairro_id, descricao, tipo) VALUES (?, ?, ?, ?)",
                    (i, i, ponto, tipo),
                )
                sigla = nome.split()[-1][:4].upper()
                con.execute(
                    "INSERT INTO sensores (codigo, ponto_id, altura_instalacao_cm, "
                    "limite_atencao_cm, limite_critico_cm) VALUES (?, ?, 200, 40, 80)",
                    (f"ESP32-{sigla}-01", i),
                )
            # leituras iniciais (sensor a 200 cm do fundo; nível = 200 - distância)
            for sensor_id, distancia in [(1, 150), (2, 112), (3, 190), (4, 185), (5, 170), (6, 196)]:
                nivel = 200 - distancia
                status = "CRITICO" if nivel >= 80 else "ATENCAO" if nivel >= 40 else "NORMAL"
                con.execute(
                    "INSERT INTO leituras (sensor_id, distancia_cm, nivel_cm, status) VALUES (?, ?, ?, ?)",
                    (sensor_id, distancia, nivel, status),
                )


def inserir(tabela: str, valores: dict) -> int:
    verificar_gravacao(tabela, valores)  # <- SINK do banco
    colunas = ", ".join(valores)
    marcadores = ", ".join("?" for _ in valores)
    with _lock, conexao() as con:
        cur = con.execute(
            f"INSERT INTO {tabela} ({colunas}) VALUES ({marcadores})",
            [str(v) if isinstance(v, str) else v for v in valores.values()],
        )
        return cur.lastrowid


def consultar(sql: str, parametros: tuple = ()) -> list[dict]:
    with conexao() as con:
        return [dict(r) for r in con.execute(sql, parametros).fetchall()]


def um(sql: str, parametros: tuple = ()) -> dict | None:
    linhas = consultar(sql, parametros)
    return linhas[0] if linhas else None


def executar(sql: str, parametros: tuple = ()) -> None:
    with _lock, conexao() as con:
        con.execute(sql, parametros)
