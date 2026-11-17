"""Entregável 2 – Taint Analysis (source -> sink)."""
import io
import logging

import pytest

from app import db
from app.cripto import cifrar
from app.taint import eventos
from app.taint.registro import TaintedStr, contaminar
from app.taint.sinks import (
    SaidaProtegida, TaintSinkBloqueado, instalar_protecao_logs, sanitizar,
)

CPF = "529.982.247-25"
SAUDE = "Diabético, usa insulina"


def codigos():
    return [e["codigo"] for e in eventos.listar()]


def test_tainted_str_propaga_em_operacoes(cliente):
    cpf = contaminar(CPF, "CPF", "$.cpf")
    assert isinstance("CPF: " + cpf, TaintedStr)
    assert isinstance(cpf + "!", TaintedStr)
    assert isinstance(cpf[:3], TaintedStr)
    assert CPF not in repr(cpf)          # repr nunca mostra o valor


def test_log_bloqueia_variavel_marcada(cliente, caplog):
    instalar_protecao_logs()
    senha = contaminar("Segredo@2026", "SENHA")
    with caplog.at_level(logging.INFO):
        logging.getLogger("teste").info("senha=%s", senha)      # console.log(senha)
    assert "Segredo@2026" not in caplog.text
    assert "[PII:SENHA bloqueado]" in caplog.text
    assert "LOG_PII_BLOQUEADO" in codigos()


def test_log_bloqueia_mesmo_sem_a_marca(cliente, caplog):
    """f-string perde o TaintedStr, mas o registro de taint ainda reconhece o valor."""
    instalar_protecao_logs()
    saude = contaminar(SAUDE, "SAUDE")
    with caplog.at_level(logging.INFO):
        logging.getLogger("teste").info(f"dados de saúde: {saude}")  # logger.info(dados_de_saude)
    assert SAUDE not in caplog.text
    evento = eventos.listar()[0]
    assert evento["farol"] == "VERMELHO"      # dado sensível sobe o farol


def test_traceback_e_sanitizado(cliente, caplog):
    instalar_protecao_logs()
    cpf = contaminar(CPF, "CPF")
    with caplog.at_level(logging.ERROR):
        try:
            raise ValueError(f"CPF {cpf} não encontrado")
        except ValueError:
            logging.getLogger("teste").exception("falhou")
    assert CPF not in caplog.text
    assert "[PII:CPF bloqueado]" in caplog.text


def test_print_bloqueado(cliente):
    tela = io.StringIO()
    saida = SaidaProtegida(tela)
    saida.write(f"debug {contaminar('Segredo@2026', 'SENHA')}\n")
    assert "Segredo@2026" not in tela.getvalue()
    assert "PRINT_PII_BLOQUEADO" in codigos()


def test_banco_recusa_pii_sem_protecao(cliente):
    cpf = contaminar(CPF, "CPF")
    with pytest.raises(TaintSinkBloqueado):
        db.inserir("relatos", {"bairro_id": 1, "nivel_agua": "baixo", "descricao_mascarada": cpf})
    assert "DB_TAINT_BLOQUEADO" in codigos()
    # criptografado pode
    db.inserir("relatos", {"bairro_id": 1, "nivel_agua": "baixo", "descricao_cifrada": cifrar(cpf)})


def test_sanitizar_texto():
    contaminar("Maria Aparecida da Silva", "NOME")
    texto, tipos = sanitizar("Cadastro de Maria Aparecida da Silva, CPF 52998224725")
    assert tipos == ["CPF", "NOME"]
    assert "Maria" not in texto and "52998224725" not in texto
