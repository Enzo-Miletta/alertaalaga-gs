"""Entregável 3 – Tradução via IA (Gemini) para o cidadão."""
import json

import httpx

from app import config
from app.ia import tradutor
from app.taint import eventos
from app.taint.registro import contaminar

CPF = "529.982.247-25"


def _evento_http(cliente):
    contaminar(CPF, "CPF")
    contaminar("Usa oxigênio em casa", "SAUDE")
    eid = eventos.registrar_evento(
        "HTTP_TAINT_SINK_BLOCKED", modulo="cidadaos", rota="GET /api/cidadaos/1", tipos=["CPF", "SAUDE"],
        detalhe_tecnico=f"Error 403: Taint Sink Blocked at /api/cidadaos/1 (cpf {CPF})",
    )
    return eventos.obter(eid)


def test_prompt_dinamico_sem_pii(cliente):
    evento = _evento_http(cliente)
    prompt = tradutor.montar_prompt(evento)
    assert prompt.startswith("Traduza a falha técnica 'Acesso não autenticado a PII bloqueado no módulo de saúde'")
    assert "cidadão leigo de 60 anos, em 2 frases" in prompt
    assert CPF not in prompt and "oxigênio" not in prompt   # nada pessoal vai para a API externa


def test_chamada_ao_gemini(cliente, monkeypatch):
    monkeypatch.setattr(config, "GEMINI_API_KEY", "chave-de-teste")
    enviado = {}

    def responder(req: httpx.Request):
        enviado["url"] = str(req.url)
        enviado["chave"] = req.headers["x-goog-api-key"]
        enviado["corpo"] = json.loads(req.content)
        texto = ("Tentaram ver seu documento de saúde sem entrar na sua conta, e nós bloqueamos. "
                 "Seus dados estão seguros. CPF 529.982.247-25.")   # IA "inventando" um CPF
        return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": texto}]}}]})

    cliente_http = httpx.Client(transport=httpx.MockTransport(responder))
    mensagem, origem = tradutor.traduzir(_evento_http(cliente), cliente_http)

    assert origem == "gemini"
    assert f"/models/{config.GEMINI_MODEL}:generateContent" in enviado["url"]
    assert enviado["chave"] == "chave-de-teste"
    assert "systemInstruction" in enviado["corpo"]
    assert CPF not in json.dumps(enviado["corpo"], ensure_ascii=False)
    assert mensagem.startswith("Tentaram ver seu documento de saúde")
    assert CPF not in mensagem                      # resposta da IA também é sanitizada


def test_cache_de_traducao(cliente, monkeypatch):
    monkeypatch.setattr(config, "GEMINI_API_KEY", "chave-de-teste")
    chamadas = []

    def responder(req):
        chamadas.append(1)
        return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": "Tudo certo."}]}}]})

    c = httpx.Client(transport=httpx.MockTransport(responder))
    evento = _evento_http(cliente)
    assert tradutor.traduzir(evento, c)[1] == "gemini"
    assert tradutor.traduzir(evento, c)[1] == "cache"
    assert len(chamadas) == 1


def test_fallback_quando_a_api_falha(cliente, monkeypatch):
    monkeypatch.setattr(config, "GEMINI_API_KEY", "chave-de-teste")
    c = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(500)))
    mensagem, origem = tradutor.traduzir(_evento_http(cliente), c)
    assert origem == "offline"
    assert mensagem.startswith("Tentaram acessar seu documento de saúde")


def test_evento_chega_traduzido_no_painel(cliente):
    _evento_http(cliente)
    e = cliente.get("/api/painel/eventos").json()[0]
    assert e["farol"] == "VERMELHO"
    assert e["mensagem_cidadao"] and e["origem_mensagem"] == "offline"
    assert CPF not in json.dumps(e, ensure_ascii=False)   # detalhe técnico também sem PII
