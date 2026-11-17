"""Tradução via IA (Risco Cidadão).

Pega um evento técnico de segurança (ex.: "Error 403: Taint Sink Blocked
at GET /api/cidadaos/3") e pede ao Gemini uma explicação em linguagem
simples para o cidadão. O resultado alimenta o dashboard.

Cuidados:
* o prompt é montado só com METADADOS do evento (tipos de dado, módulo,
  código). Nenhum valor pessoal vai para a API externa, e o texto ainda
  passa por verificar_saida_externa() antes de sair;
* a resposta da IA também é sanitizada (a IA não pode "inventar" um CPF);
* sem chave, ou se a API falhar, entra uma tradução local (modo offline),
  para o painel nunca ficar sem mensagem;
* traduções iguais (mesmo código + tipos + módulo) ficam em cache.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time

import httpx

from .. import config, db
from ..taint import eventos
from ..taint.sinks import nomes_legiveis, sanitizar, verificar_saida_externa

log = logging.getLogger("alagaalerta.ia")

INSTRUCAO_SISTEMA = """Você é o assistente de privacidade do AlagaAlerta, um app de alertas de \
alagamento usado por moradores de São Paulo. Você traduz eventos técnicos de segurança para \
mensagens curtas ao cidadão.
Regras:
- Português do Brasil, linguagem simples, tom calmo e respeitoso, sem alarmismo.
- No máximo 2 frases, falando diretamente com a pessoa ("seu", "sua").
- Não use termos técnicos: PII, taint, sink, log, HTTP, API, token, middleware, servidor, \
banco de dados, criptografia, código de erro.
- Diga o que aconteceu com os dados da pessoa e deixe claro se eles ficaram protegidos.
- Se a pessoa precisar fazer algo, diga em palavras simples; se não, tranquilize.
- Nunca invente nomes, números, documentos ou detalhes que não estejam no evento.
- Responda só com a mensagem, sem aspas, sem título e sem emojis."""

MODULOS = {
    "cidadaos": "cadastro de moradores",
    "relatos": "relatos de alagamento",
    "login": "entrada na conta",
    "alagaalerta.cidadaos": "cadastro de moradores",
    "alagaalerta.relatos": "relatos de alagamento",
    "alagaalerta.pii": "recebimento de dados",
    "alagaalerta.app": "sistema",
    "console": "sistema",
}

FAROL_LEGIVEL = {"VERDE": "tudo certo", "AMARELO": "atenção", "VERMELHO": "risco bloqueado"}

_cache: dict[tuple, str] = {}
_cache_lock = threading.Lock()
_pausado_ate: dict[str, float] = {}  # modelo sem cota/sobrecarregado fica de lado por um tempo
PAUSA_SEGUNDOS = 120


def _modulo_legivel(evento: dict) -> str:
    if "SAUDE" in evento["tipos"]:
        return "saúde"
    return MODULOS.get(evento.get("modulo") or "", evento.get("modulo") or "sistema")


def montar_prompt(evento: dict, publico: str | None = None) -> str:
    """Prompt dinâmico, no formato pedido: 'Traduza a falha técnica X para Y, em 2 frases'."""
    publico = publico or config.PUBLICO_ALVO
    falha = f"{evento['descricao_tecnica']} no módulo de {_modulo_legivel(evento)}"
    prompt = (
        f"Traduza a falha técnica '{falha}' para {publico}, em 2 frases.\n"
        f"Dados do evento (sem nenhum dado pessoal):\n"
        f"- situação no painel: {evento['farol']} ({FAROL_LEGIVEL[evento['farol']]})\n"
        f"- tipos de informação envolvidos: {', '.join(nomes_legiveis(evento['tipos'])) or 'nenhum'}\n"
        f"- registro técnico: {evento['detalhe_tecnico']}"
    )
    return verificar_saida_externa(prompt)  # sink externo: nada de PII sai daqui


FEMININOS = {"SENHA", "SAUDE", "DATA_NASCIMENTO"}


def _juntar(itens: list[str]) -> str:
    return ", ".join(itens[:-1]) + f" e {itens[-1]}" if len(itens) > 1 else (itens[0] if itens else "")


def com_possessivo(tipos: list[str]) -> str:
    """['CPF', 'SENHA'] -> 'seu CPF e sua senha'."""
    itens = [("sua " if t in FEMININOS else "seu ") + n for t, n in zip(sorted(set(tipos)), nomes_legiveis(tipos))]
    return _juntar(itens) or "seus dados"


def traducao_offline(evento: dict) -> str:
    """Tradução local por modelo de frases, usada sem chave ou se a IA falhar."""
    lista = _juntar(nomes_legiveis(evento["tipos"])) or "dados"
    possessivo = com_possessivo(evento["tipos"])
    codigo = evento["codigo"]
    if codigo == "PII_PROTEGIDA":
        return (f"Recebemos seus dados ({lista}) e guardamos tudo de forma protegida. "
                "Só você consegue ver as informações completas.")
    if codigo in ("LOG_PII_BLOQUEADO", "PRINT_PII_BLOQUEADO"):
        return (f"Uma anotação interna do sistema ia mostrar {possessivo}, mas nós bloqueamos e "
                "guardamos só uma versão escondida. Seus dados continuam protegidos e você não precisa fazer nada.")
    if codigo == "ERRO_PII_SANITIZADO":
        return ("Tivemos um problema ao conferir as informações enviadas, mas nenhum dado seu apareceu na tela. "
                "Confira o que foi digitado e tente de novo.")
    if codigo == "DB_TAINT_BLOQUEADO":
        return (f"O sistema bloqueou uma tentativa de guardar {possessivo} sem proteção. "
                "Suas informações continuam seguras.")
    if codigo == "HTTP_TAINT_SINK_BLOCKED":
        alvo = "seu documento de saúde" if "SAUDE" in evento["tipos"] else f"seus dados ({lista})"
        return (f"Tentaram acessar {alvo} sem entrar na sua conta, mas nosso sistema bloqueou a ação "
                "para proteger sua privacidade. Se não foi você, troque sua senha por precaução.")
    return "Nosso sistema registrou um evento de segurança e seus dados continuam protegidos."


def _limpar_resposta(texto: str) -> str:
    texto = re.sub(r"\s+", " ", texto).strip().strip('"“”')
    frases = re.split(r"(?<=[.!?])\s+", texto)
    texto = " ".join(frases[:2])
    limpo, _ = sanitizar(texto)  # a resposta da IA também passa pela camada de taint
    return limpo[:400]


def chamar_gemini(prompt: str, cliente: httpx.Client | None = None) -> str:
    """Chama a API do Gemini (generateContent). Tenta o modelo principal e o reserva."""
    if not config.GEMINI_API_KEY:
        raise RuntimeError("GEMINI_API_KEY não configurada")
    corpo = {
        "systemInstruction": {"parts": [{"text": INSTRUCAO_SISTEMA}]},
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.4},
    }
    cabecalhos = {"x-goog-api-key": config.GEMINI_API_KEY, "Content-Type": "application/json"}
    if cliente is None:
        with httpx.Client(timeout=20) as novo:
            return chamar_gemini(prompt, novo)
    ultimo_erro: Exception | None = None
    modelos = list(dict.fromkeys([config.GEMINI_MODEL, config.GEMINI_MODEL_RESERVA]))
    disponiveis = [m for m in modelos if _pausado_ate.get(m, 0) < time.monotonic()] or modelos
    for modelo in disponiveis:
        for tentativa in range(2):
            try:
                r = cliente.post(config.GEMINI_URL.format(modelo=modelo), json=corpo, headers=cabecalhos)
                if r.status_code == 429 and tentativa == 0:  # limite do plano gratuito
                    time.sleep(6)
                    continue
                r.raise_for_status()
                partes = r.json()["candidates"][0]["content"]["parts"]
                texto = "".join(p.get("text", "") for p in partes if not p.get("thought"))
                if texto.strip():
                    log.info("Gemini (%s) traduziu o evento", modelo)
                    return texto
                raise ValueError("resposta vazia")
            except Exception as erro:  # tenta o próximo modelo (ex.: 503 alta demanda)
                ultimo_erro = erro
                resposta = getattr(erro, "response", None)
                motivo = f"HTTP {resposta.status_code}" if resposta is not None else type(erro).__name__
                if resposta is not None and resposta.status_code in (429, 503):
                    _pausado_ate[modelo] = time.monotonic() + PAUSA_SEGUNDOS
                log.warning("Gemini (%s) falhou: %s; tentando o próximo modelo", modelo, motivo)
                break
    raise RuntimeError(f"Gemini indisponível: {ultimo_erro}")


def traduzir(evento: dict, cliente: httpx.Client | None = None) -> tuple[str, str]:
    """Devolve (mensagem para o cidadão, origem: gemini | cache | offline)."""
    chave = (evento["codigo"], tuple(evento["tipos"]), _modulo_legivel(evento))
    with _cache_lock:
        if chave in _cache:
            return _cache[chave], "cache"
    try:
        mensagem = _limpar_resposta(chamar_gemini(montar_prompt(evento), cliente))
        origem = "gemini"
        with _cache_lock:
            _cache[chave] = mensagem
    except Exception:
        mensagem, origem = traducao_offline(evento), "offline"
    return mensagem, origem


def limpar_cache() -> None:
    with _cache_lock:
        _cache.clear()
    _pausado_ate.clear()


def traduzir_evento(evento_id: int, cliente: httpx.Client | None = None) -> None:
    evento = eventos.obter(evento_id)
    if not evento or evento.get("mensagem_cidadao"):
        return
    mensagem, origem = traduzir(evento, cliente)
    db.executar(
        "UPDATE eventos_seguranca SET mensagem_cidadao = ?, origem_mensagem = ? WHERE id = ?",
        (mensagem, origem, evento_id),
    )


def _trabalhador() -> None:
    while True:
        evento_id = eventos.fila_traducao.get()
        try:
            traduzir_evento(evento_id)
        except Exception as erro:  # nunca derruba a thread
            log.error("Falha ao traduzir evento %s: %s", evento_id, type(erro).__name__)


_thread: threading.Thread | None = None


def iniciar_trabalhador() -> None:
    """Thread de fundo que traduz os eventos sem atrasar as requisições."""
    global _thread
    if _thread is None or not _thread.is_alive():
        _thread = threading.Thread(target=_trabalhador, name="tradutor-ia", daemon=True)
        _thread.start()
        # traduz o que ficou pendente de uma execução anterior
        for e in db.consultar("SELECT id FROM eventos_seguranca WHERE mensagem_cidadao IS NULL"):
            eventos.fila_traducao.put(e["id"])


def status() -> dict:
    return {
        "provedor": "Google Gemini" if config.GEMINI_API_KEY else "offline (sem chave)",
        "modelo": config.GEMINI_MODEL if config.GEMINI_API_KEY else None,
        "modelo_reserva": config.GEMINI_MODEL_RESERVA if config.GEMINI_API_KEY else None,
        "publico_alvo": config.PUBLICO_ALVO,
    }
