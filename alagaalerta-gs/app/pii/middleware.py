"""Middleware interceptador de PII (o SOURCE do taint analysis).

Toda requisição com corpo JSON passa por aqui ANTES de chegar na rota:

1. o corpo é lido e escaneado pelo motor de parsing (parser.mascarar);
2. cada PII encontrada é "tagueada": entra no registro de taint;
3. o log de entrada grava só a versão mascarada do payload;
4. os achados ficam em request.state.pii para a rota usar.
"""
from __future__ import annotations

import json
import logging

from ..taint.registro import registro
from .parser import mascarar, resumo_tipos

log = logging.getLogger("alagaalerta.pii")


class MiddlewarePII:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in {"POST", "PUT", "PATCH"}:
            return await self.app(scope, receive, send)

        # 1) lê o corpo inteiro da requisição
        partes, mais = [], True
        while mais:
            msg = await receive()
            partes.append(msg.get("body", b""))
            mais = msg.get("more_body", False)
        corpo = b"".join(partes)

        achados = []
        cabecalhos = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        if corpo and "application/json" in cabecalhos.get("content-type", ""):
            try:
                dados = json.loads(corpo)
            except ValueError:
                dados = None
            if dados is not None:
                # 2) escaneia, mascara e registra o taint
                mascarado, achados = mascarar(dados)
                registro.registrar_achados(achados)
                # 3) o log de entrada só recebe a versão mascarada
                log.info(
                    "Entrada %s %s | PII=%s | payload=%s",
                    scope["method"], scope["path"], resumo_tipos(achados) or "nenhuma",
                    json.dumps(mascarado, ensure_ascii=False),
                )

        # 4) disponibiliza os achados para a rota (request.state.pii)
        scope.setdefault("state", {})["pii"] = achados

        entregue = False

        async def receber_de_novo():
            nonlocal entregue
            if not entregue:
                entregue = True
                return {"type": "http.request", "body": corpo, "more_body": False}
            return await receive()

        await self.app(scope, receber_de_novo, send)
