"""Camada de validação antes das SAÍDAS do sistema (sinks).

Sinks protegidos:
  1. logging (logger.info, logger.error, tracebacks)   -> instalar_protecao_logs()
  2. console (print, o "console.log" do Python)          -> instalar_protecao_print()
  3. respostas HTTP não autenticadas                     -> GuardaRespostaTaint
  4. mensagens de erro que voltam para a tela             -> sanitizar() nos handlers
  5. banco de dados (gravar PII sem proteção)             -> verificar_gravacao()
  6. API externa de IA (o prompt nunca leva PII)          -> verificar_saida_externa()

Regra: se uma variável marcada como PII (TaintedStr) ou um valor que
consta no registro de taint chega a um desses pontos, a saída é bloqueada
ou o valor é trocado pela máscara, e um evento de segurança é registrado.
"""
from __future__ import annotations

import json
import logging
import sys
import threading
import traceback
from typing import Any, Iterable

from ..pii.detectores import TIPOS, encontrar_no_texto
from .registro import TaintedStr, registro

_local = threading.local()  # evita recursão quando o próprio evento é registrado


class TaintSinkBloqueado(Exception):
    """Lançada quando um dado contaminado tenta chegar a um sink proibido."""

    def __init__(self, sink: str, tipos: Iterable[str], detalhe: str = ""):
        self.sink = sink
        self.tipos = sorted(set(tipos))
        self.detalhe = detalhe
        super().__init__(f"Taint Sink Blocked [{sink}] tipos={self.tipos} {detalhe}".strip())


# --------------------------------------------------------------------------
# Inspeção de conteúdo
# --------------------------------------------------------------------------


def inspecionar(texto: str) -> list[tuple[int, int, str]]:
    """PII no texto: valores do registro de taint + detectores de regex."""
    if not texto:
        return []
    achados = registro.encontrar(texto)
    ocupado = [(i, f) for i, f, _ in achados]
    for i, f, tipo in encontrar_no_texto(texto):
        if not any(i < of and f > oi for oi, of in ocupado):
            achados.append((i, f, tipo))
            ocupado.append((i, f))
    return sorted(achados)


def sanitizar(texto: Any) -> tuple[str, list[str]]:
    """Troca cada PII por [PII:TIPO bloqueado]. Devolve (texto limpo, tipos)."""
    texto = str(texto)
    achados = inspecionar(texto)
    if not achados:
        return texto, []
    partes, ultimo = [], 0
    for i, f, tipo in achados:
        partes.append(texto[ultimo:i])
        partes.append(f"[PII:{tipo} bloqueado]")
        ultimo = f
    partes.append(texto[ultimo:])
    return "".join(partes), sorted({t for _, _, t in achados})


def tipos_contaminados(valores: Iterable[Any]) -> list[str]:
    tipos = set()
    for v in valores:
        if isinstance(v, TaintedStr):
            tipos.add(v.tipo)
    return sorted(tipos)


def _registrar(codigo: str, **kwargs) -> int | None:
    if getattr(_local, "registrando", False):
        return None
    _local.registrando = True
    try:
        from .eventos import registrar_evento

        return registrar_evento(codigo, **kwargs)
    finally:
        _local.registrando = False


# --------------------------------------------------------------------------
# Sink 1: logging
# --------------------------------------------------------------------------

_fabrica_original = None


def _proteger_registro_log(rec: logging.LogRecord) -> None:
    if getattr(_local, "registrando", False):
        return
    tipos = set()
    args = rec.args if isinstance(rec.args, tuple) else (rec.args,) if rec.args else ()
    tipos.update(tipos_contaminados(args))
    tipos.update(tipos_contaminados([rec.msg]))
    try:
        mensagem = rec.getMessage()
    except Exception:  # argumentos inválidos: deixa o logging tratar
        return
    limpa, tipos_texto = sanitizar(mensagem)
    tipos.update(tipos_texto)
    if tipos:
        rec.msg = f"{limpa}  [taint: PII bloqueada no log]"
        rec.args = None

    if rec.exc_info:
        tb = "".join(traceback.format_exception(*rec.exc_info)).rstrip("\n")
        tb_limpo, tipos_tb = sanitizar(tb)
        if tipos_tb:
            rec.exc_info = None
            rec.exc_text = tb_limpo
            tipos.update(tipos_tb)

    if tipos:
        _registrar(
            "LOG_PII_BLOQUEADO",
            modulo=rec.name,
            tipos=tipos,
            detalhe_tecnico=(
                f"Taint sink 'logging' bloqueado: o logger '{rec.name}' "
                f"({rec.levelname}, {rec.module}.py:{rec.lineno}) tentou gravar "
                f"PII em texto claro ({', '.join(sorted(tipos))}). Valor substituído pela máscara."
            ),
        )


def instalar_protecao_logs() -> None:
    """Toda linha de log, de qualquer logger, passa pela validação.

    Usa a LogRecordFactory do Python: o registro é sanitizado no momento
    em que é criado, antes de chegar a qualquer handler (tela ou arquivo).
    """
    global _fabrica_original
    if _fabrica_original is not None:
        return
    _fabrica_original = logging.getLogRecordFactory()

    def fabrica(*args, **kwargs):
        rec = _fabrica_original(*args, **kwargs)
        _proteger_registro_log(rec)
        return rec

    logging.setLogRecordFactory(fabrica)


# --------------------------------------------------------------------------
# Sink 2: console (print)
# --------------------------------------------------------------------------


class SaidaProtegida:
    """Envolve sys.stdout: o que tiver PII é mascarado antes de aparecer."""

    def __init__(self, original):
        self._original = original

    def write(self, texto):
        if getattr(_local, "registrando", False) or not texto.strip():
            return self._original.write(texto)
        limpo, tipos = sanitizar(texto)
        if tipos:
            _registrar(
                "PRINT_PII_BLOQUEADO",
                modulo="console",
                tipos=tipos,
                detalhe_tecnico=(
                    "Taint sink 'stdout' bloqueado: print() tentou exibir PII "
                    f"({', '.join(tipos)}) no console. Valor substituído pela máscara."
                ),
            )
        return self._original.write(limpo)

    def __getattr__(self, nome):
        return getattr(self._original, nome)


def instalar_protecao_print() -> None:
    if not isinstance(sys.stdout, SaidaProtegida):
        sys.stdout = SaidaProtegida(sys.stdout)


# --------------------------------------------------------------------------
# Sink 3: respostas HTTP não autenticadas (middleware ASGI)
# --------------------------------------------------------------------------

TIPOS_INSPECIONADOS = ("application/json", "text/plain", "text/html")


class GuardaRespostaTaint:
    """Antes de a resposta sair, confere se ela leva PII.

    * Requisição autenticada (token de sessão válido): a resposta passa.
    * Requisição sem autenticação: se o corpo tiver PII, a resposta é
      trocada por um erro 403 TAINT_SINK_BLOCKED e o evento é registrado.

    Isso vale para todas as rotas /api, inclusive uma rota em que alguém
    esqueça de exigir login: a política fica centralizada aqui.
    """

    def __init__(self, app, verificar_sessao):
        self.app = app
        self.verificar_sessao = verificar_sessao

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith("/api"):
            return await self.app(scope, receive, send)

        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        if self.verificar_sessao(headers.get("authorization", "")):
            return await self.app(scope, receive, send)

        inicio: dict = {}
        partes: list[bytes] = []

        async def enviar(msg):
            if msg["type"] == "http.response.start":
                inicio.update(msg)
                return
            if msg["type"] != "http.response.body":
                return await send(msg)
            partes.append(msg.get("body", b""))
            if msg.get("more_body"):
                return
            corpo = b"".join(partes)
            cabecalhos = {k.decode().lower(): v.decode() for k, v in inicio.get("headers", [])}
            tipo_conteudo = cabecalhos.get("content-type", "")
            achados = []
            if any(t in tipo_conteudo for t in TIPOS_INSPECIONADOS):
                achados = inspecionar(corpo.decode("utf-8", "replace"))
            if not achados:
                await send(inicio)
                return await send({"type": "http.response.body", "body": corpo})

            tipos = sorted({t for _, _, t in achados})
            metodo, rota = scope["method"], scope["path"]
            evento_id = _registrar(
                "HTTP_TAINT_SINK_BLOCKED",
                modulo=rota.split("/")[2] if rota.count("/") >= 2 else "api",
                rota=f"{metodo} {rota}",
                tipos=tipos,
                detalhe_tecnico=(
                    f"Error 403: Taint Sink Blocked at {metodo} {rota}. Resposta HTTP "
                    f"não autenticada continha PII ({', '.join(tipos)}); "
                    f"status original {inicio.get('status')}, corpo descartado."
                ),
            )
            novo = json.dumps(
                {
                    "erro": "TAINT_SINK_BLOCKED",
                    "status": 403,
                    "mensagem": "A resposta continha dados pessoais e a requisição não está autenticada.",
                    "tipos_bloqueados": tipos,
                    "evento_id": evento_id,
                },
                ensure_ascii=False,
            ).encode()
            await send({
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"application/json; charset=utf-8"),
                    (b"content-length", str(len(novo)).encode()),
                ],
            })
            await send({"type": "http.response.body", "body": novo})

        await self.app(scope, receive, enviar)


# --------------------------------------------------------------------------
# Sink 5: banco de dados
# --------------------------------------------------------------------------


def verificar_gravacao(tabela: str, valores: dict) -> None:
    """Só valores protegidos (ou sem PII) podem ser gravados."""
    from ..cripto import Protegido

    tipos = set()
    for campo, v in valores.items():
        if isinstance(v, Protegido) or not isinstance(v, str):
            continue
        if isinstance(v, TaintedStr):
            tipos.add(v.tipo)
            continue
        tipos.update(t for _, _, t in inspecionar(v))
    if tipos:
        _registrar(
            "DB_TAINT_BLOQUEADO",
            modulo=tabela,
            tipos=tipos,
            detalhe_tecnico=(
                f"Taint sink 'database' bloqueado: INSERT em '{tabela}' com PII "
                f"sem criptografia ({', '.join(sorted(tipos))}). Gravação cancelada."
            ),
        )
        raise TaintSinkBloqueado("database", tipos, f"tabela={tabela}")


# --------------------------------------------------------------------------
# Sink 6: API externa (IA)
# --------------------------------------------------------------------------


def verificar_saida_externa(texto: str) -> str:
    """O texto enviado para fora (prompt da IA) nunca leva PII."""
    limpo, _ = sanitizar(texto)
    return limpo


def nomes_legiveis(tipos: Iterable[str]) -> list[str]:
    return [TIPOS[t].descricao for t in sorted(set(tipos)) if t in TIPOS]
