"""AlagaAlerta – API (FastAPI).

Sensores ESP32 medem o nível da água em bueiros e córregos, o backend gera
alertas por bairro e o cidadão vê os pontos de risco e envia relatos.

Para a Global Solution, a API implementa:
  1. Mapeamento de PII ............ app/pii (middleware + regex + máscaras)
  2. Taint Analysis ............... app/taint (source -> sinks bloqueados)
  3. Tradução via IA (Gemini) ..... app/ia + dashboard em app/static
"""
from __future__ import annotations

import io
import logging
import secrets
import sys
from contextlib import asynccontextmanager, redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import config, db
from .cripto import (
    Protegido, cifrar, conferir_senha, decifrar, hash_busca, hash_senha, hash_token, proteger,
)
from .ia import tradutor
from .pii.detectores import cpf_valido
from .pii.middleware import MiddlewarePII
from .pii.parser import escanear, escanear_texto, mascarar_texto, resumo_tipos
from .taint import eventos
from .taint.registro import contaminar_payload, registro
from .taint.sinks import (
    GuardaRespostaTaint, SaidaProtegida, TaintSinkBloqueado, instalar_protecao_logs, instalar_protecao_print,
    sanitizar,
)

log = logging.getLogger("alagaalerta.app")
log_cidadaos = logging.getLogger("alagaalerta.cidadaos")
log_auditoria = logging.getLogger("alagaalerta.auditoria")

PASTA_STATIC = Path(__file__).parent / "static"


# --------------------------------------------------------------------------
# Inicialização
# --------------------------------------------------------------------------


def configurar_logs() -> None:
    config.PASTA_LOGS.mkdir(parents=True, exist_ok=True)
    formato = logging.Formatter("%(asctime)s %(levelname)-7s [%(name)s] %(message)s")
    raiz = logging.getLogger()
    raiz.setLevel(logging.INFO)
    if not any(getattr(h, "_alaga", False) for h in raiz.handlers):
        arquivo = logging.FileHandler(config.ARQUIVO_LOG, encoding="utf-8")
        tela = logging.StreamHandler(sys.stderr)
        for h in (arquivo, tela):
            h.setFormatter(formato)
            h._alaga = True
            raiz.addHandler(h)
        logging.getLogger("uvicorn").addHandler(arquivo)  # tracebacks também vão para o arquivo


def recarregar_registro_taint() -> None:
    """Depois de reiniciar, volta a marcar como PII os dados já cadastrados."""
    for c in db.consultar("SELECT * FROM cidadaos"):
        for tipo, coluna in [("NOME", "nome"), ("CPF", "cpf"), ("EMAIL", "email"),
                             ("TELEFONE", "telefone"), ("CEP", "cep"), ("SAUDE", "saude")]:
            decifrar(c[f"{coluna}_cifrado"], tipo)
    for r in db.consultar("SELECT * FROM relatos"):
        decifrar(r["contato_cifrado"], "TELEFONE")
        decifrar(r["saude_cifrado"], "SAUDE")
        texto = decifrar(r["descricao_cifrada"], "SAUDE")
        if texto:
            registro.registrar_achados(escanear_texto(str(texto)))


@asynccontextmanager
async def ciclo_de_vida(_: FastAPI):
    configurar_logs()
    instalar_protecao_logs()
    if config.PROTEGER_PRINT:
        instalar_protecao_print()
    db.iniciar()
    recarregar_registro_taint()
    if not config.TRADUCAO_SINCRONA:
        tradutor.iniciar_trabalhador()
    log.info("AlagaAlerta no ar | IA: %s", tradutor.status()["provedor"])
    yield


# --------------------------------------------------------------------------
# Sessão (login)
# --------------------------------------------------------------------------


def sessao_por_header(authorization: str) -> int | None:
    if not authorization or not authorization.lower().startswith("bearer "):
        return None
    sessao = db.um(
        "SELECT cidadao_id FROM sessoes WHERE token_hash = ? AND expira_em > datetime('now', 'localtime')",
        (hash_token(authorization[7:].strip()),),
    )
    return sessao["cidadao_id"] if sessao else None


app = FastAPI(
    title="AlagaAlerta API",
    version="1.0.0",
    description="Alertas de alagamento com proteção de dados pessoais (PII + Taint Analysis + IA).",
    lifespan=ciclo_de_vida,
)
# Ordem das camadas: MiddlewarePII (entrada) -> GuardaRespostaTaint (saída HTTP) -> rotas
app.add_middleware(GuardaRespostaTaint, verificar_sessao=sessao_por_header)
app.add_middleware(MiddlewarePII)
app.mount("/static", StaticFiles(directory=PASTA_STATIC), name="static")


# --------------------------------------------------------------------------
# Erros: nada de PII estourando na tela
# --------------------------------------------------------------------------


class DadoInvalido(Exception):
    pass


def _resposta_erro(request: Request, exc: Exception, status: int, codigo: str) -> JSONResponse:
    texto, tipos = sanitizar(str(exc))  # <- sink "mensagem de erro"
    evento_id = None
    if tipos:
        evento_id = eventos.registrar_evento(
            "ERRO_PII_SANITIZADO",
            modulo=request.url.path.split("/")[2] if request.url.path.count("/") >= 2 else "api",
            rota=f"{request.method} {request.url.path}",
            tipos=tipos,
            detalhe_tecnico=(
                f"Error {status}: {type(exc).__name__} com PII na mensagem ({', '.join(tipos)}) "
                f"em {request.method} {request.url.path}; texto sanitizado antes de ir para a tela e para o log."
            ),
        )
    return JSONResponse(status_code=status, content={"erro": codigo, "mensagem": texto, "evento_id": evento_id})


@app.exception_handler(DadoInvalido)
async def tratar_dado_invalido(request: Request, exc: DadoInvalido):
    return _resposta_erro(request, exc, 400, "DADO_INVALIDO")


@app.exception_handler(TaintSinkBloqueado)
async def tratar_taint(request: Request, exc: TaintSinkBloqueado):
    return _resposta_erro(request, exc, 500, "TAINT_SINK_BLOCKED")


@app.exception_handler(Exception)
async def tratar_erro_inesperado(request: Request, exc: Exception):
    return _resposta_erro(request, exc, 500, "ERRO_INTERNO")


@app.exception_handler(RequestValidationError)
async def tratar_validacao(request: Request, exc: RequestValidationError):
    # O handler padrão do FastAPI devolve o valor digitado ("input") – poderia ser uma senha.
    problemas = [
        {"campo": ".".join(str(p) for p in e["loc"][1:]) or "corpo", "problema": e["msg"]}
        for e in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"erro": "VALIDACAO", "problemas": problemas})


# --------------------------------------------------------------------------
# Modelos
# --------------------------------------------------------------------------


class CidadaoEntrada(BaseModel):
    nome: str = Field(min_length=3, max_length=120)
    cpf: str
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    telefone: str
    senha: str = Field(min_length=6)
    bairro: str
    cep: str | None = None
    condicao_saude: str | None = Field(None, description="Opcional: usada para priorizar resgate")


class LoginEntrada(BaseModel):
    cpf: str
    senha: str


class RelatoEntrada(BaseModel):
    bairro: str
    nivel_agua: Literal["baixo", "medio", "alto"]
    descricao: str = Field(min_length=5, max_length=1000)
    precisa_resgate: bool = False
    contato_telefone: str | None = None
    condicao_saude: str | None = None
    latitude: float | None = None
    longitude: float | None = None


class LeituraEntrada(BaseModel):
    distancia_cm: float = Field(gt=0, lt=1000, description="Distância medida pelo sensor ultrassônico")


def marcar(corpo: BaseModel) -> tuple[dict, list]:
    """Escaneia o corpo já validado e devolve (dados com TaintedStr nos campos PII, achados).

    O MiddlewarePII já registrou o taint do JSON bruto; aqui a marcação é refeita
    sobre o modelo validado, para cobrir também valores padrão do modelo.
    """
    bruto = corpo.model_dump()
    achados = escanear(bruto)
    return contaminar_payload(bruto, achados), achados


def _bairro(nome: str) -> dict:
    b = db.um("SELECT * FROM bairros WHERE lower(nome) = lower(?)", (nome.strip(),))
    if not b:
        nomes = [x["nome"] for x in db.consultar("SELECT nome FROM bairros ORDER BY nome")]
        raise HTTPException(422, f"Bairro não atendido. Opções: {', '.join(nomes)}")
    return b


# --------------------------------------------------------------------------
# Páginas e status
# --------------------------------------------------------------------------


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(PASTA_STATIC / "index.html")


@app.get("/api/status")
def status():
    return {
        "sistema": "AlagaAlerta",
        "ia": tradutor.status(),
        "valores_rastreados_taint": len(registro),
        "modo_demo": config.MODO_DEMO,
    }


# --------------------------------------------------------------------------
# Alagamentos: bairros, sensores (ESP32), alertas, relatos
# --------------------------------------------------------------------------


@app.get("/api/bairros")
def listar_bairros():
    return db.consultar(
        """
        SELECT b.id, b.nome, b.zona, p.descricao AS ponto_risco, s.codigo AS sensor,
               l.nivel_cm, l.status, l.criado_em AS ultima_leitura,
               (SELECT COUNT(*) FROM relatos r WHERE r.bairro_id = b.id
                  AND r.criado_em >= datetime('now', 'localtime', '-1 day')) AS relatos_24h
        FROM bairros b
        JOIN pontos_risco p ON p.bairro_id = b.id
        JOIN sensores s ON s.ponto_id = p.id
        LEFT JOIN leituras l ON l.id = (SELECT MAX(id) FROM leituras WHERE sensor_id = s.id)
        ORDER BY l.nivel_cm DESC
        """
    )


@app.post("/api/sensores/{codigo}/leituras", status_code=201)
def registrar_leitura(codigo: str, leitura: LeituraEntrada):
    """Recebe a medição do ESP32 (sensor ultrassônico apontado para a água)."""
    s = db.um(
        "SELECT s.*, p.bairro_id FROM sensores s JOIN pontos_risco p ON p.id = s.ponto_id WHERE s.codigo = ?",
        (codigo,),
    )
    if not s:
        raise HTTPException(404, "Sensor não cadastrado")
    nivel = round(max(0.0, s["altura_instalacao_cm"] - leitura.distancia_cm), 1)
    status_ = ("CRITICO" if nivel >= s["limite_critico_cm"]
               else "ATENCAO" if nivel >= s["limite_atencao_cm"] else "NORMAL")
    anterior = db.um("SELECT status FROM leituras WHERE sensor_id = ? ORDER BY id DESC LIMIT 1", (s["id"],))
    db.inserir("leituras", {"sensor_id": s["id"], "distancia_cm": leitura.distancia_cm,
                            "nivel_cm": nivel, "status": status_})
    if status_ != "NORMAL" and (not anterior or anterior["status"] != status_):
        bairro = db.um("SELECT nome FROM bairros WHERE id = ?", (s["bairro_id"],))["nome"]
        db.inserir("alertas", {"bairro_id": s["bairro_id"], "nivel": status_, "origem": "sensor",
                               "mensagem": f"Água a {nivel:.0f} cm no ponto monitorado em {bairro}."})
    return {"sensor": codigo, "nivel_cm": nivel, "status": status_}


@app.get("/api/alertas")
def listar_alertas():
    return db.consultar(
        "SELECT a.id, b.nome AS bairro, a.nivel, a.origem, a.mensagem, a.criado_em "
        "FROM alertas a JOIN bairros b ON b.id = a.bairro_id ORDER BY a.id DESC LIMIT 20"
    )


@app.post("/api/relatos", status_code=201)
def criar_relato(corpo: RelatoEntrada, request: Request):
    """Cidadão relata um alagamento. Pode ser anônimo ou logado."""
    dados, achados = marcar(corpo)                    # campos PII viram TaintedStr
    bairro = _bairro(dados["bairro"])
    descricao_publica, _ = mascarar_texto(dados["descricao"])
    contato_m, contato_c = proteger("TELEFONE", dados["contato_telefone"])
    saude_m, saude_c = proteger("SAUDE", dados["condicao_saude"])
    cidadao_id = sessao_por_header(request.headers.get("authorization", ""))

    relato_id = db.inserir("relatos", {
        "cidadao_id": cidadao_id,
        "bairro_id": bairro["id"],
        "nivel_agua": dados["nivel_agua"],
        "precisa_resgate": int(dados["precisa_resgate"]),
        "descricao_mascarada": Protegido(descricao_publica),
        "descricao_cifrada": cifrar(dados["descricao"]),
        "contato_mascarado": contato_m, "contato_cifrado": contato_c,
        "saude_mascarado": saude_m, "saude_cifrado": saude_c,
        "latitude": dados["latitude"], "longitude": dados["longitude"],
    })
    if dados["nivel_agua"] == "alto" or dados["precisa_resgate"]:
        texto = "pedido de resgate" if dados["precisa_resgate"] else "relato de água alta"
        db.inserir("alertas", {"bairro_id": bairro["id"], "nivel": "ATENCAO", "origem": "relato",
                               "mensagem": f"Novo {texto} de morador em {bairro['nome']}."})
    if achados:
        eventos.registrar_evento(
            "PII_PROTEGIDA", modulo="relatos", rota="POST /api/relatos",
            tipos=resumo_tipos(achados), cidadao_id=cidadao_id,
            detalhe_tecnico=(
                f"PII detectada no payload de POST /api/relatos em "
                f"{', '.join(sorted({a.caminho for a in achados}))}; texto público mascarado e "
                "original criptografado (Fernet) antes de gravar."
            ),
        )
    return {
        "id": relato_id,
        "bairro": bairro["nome"],
        "nivel_agua": dados["nivel_agua"],
        "descricao_publica": descricao_publica,
        "prioridade_resgate": bool(dados["precisa_resgate"] or dados["condicao_saude"]),
        "pii_detectada": [a.publico() for a in achados],
    }


@app.get("/api/relatos")
def listar_relatos():
    return db.consultar(
        "SELECT r.id, b.nome AS bairro, r.nivel_agua, r.precisa_resgate, "
        "r.descricao_mascarada AS descricao, r.criado_em "
        "FROM relatos r JOIN bairros b ON b.id = r.bairro_id ORDER BY r.id DESC LIMIT 20"
    )


# --------------------------------------------------------------------------
# Cidadãos
# --------------------------------------------------------------------------


@app.post("/api/cidadaos", status_code=201)
def cadastrar_cidadao(corpo: CidadaoEntrada, request: Request):
    dados, achados = marcar(corpo)                    # campos PII viram TaintedStr

    if not cpf_valido(dados["cpf"]):
        # Mensagem "descuidada" de propósito: o handler de erro sanitiza antes de mostrar.
        raise DadoInvalido(f"CPF inválido recebido no cadastro: {dados['cpf']}")
    if db.um("SELECT id FROM cidadaos WHERE cpf_busca = ?", (hash_busca(dados["cpf"]),)):
        raise HTTPException(409, "Este CPF já está cadastrado.")
    bairro = _bairro(dados["bairro"])

    protegidos = {campo: proteger(tipo, dados[chave]) for campo, tipo, chave in [
        ("nome", "NOME", "nome"), ("cpf", "CPF", "cpf"), ("email", "EMAIL", "email"),
        ("telefone", "TELEFONE", "telefone"), ("cep", "CEP", "cep"), ("saude", "SAUDE", "condicao_saude"),
    ]}
    registro_db = {"cpf_busca": hash_busca(dados["cpf"]), "senha_hash": hash_senha(dados["senha"]),
                   "bairro_id": bairro["id"]}
    for campo, (mascarado, cifrado) in protegidos.items():
        registro_db[f"{campo}_mascarado"] = mascarado
        registro_db[f"{campo}_cifrado"] = cifrado
    cidadao_id = db.inserir("cidadaos", registro_db)

    log_cidadaos.info("Cadastro %s criado no bairro %s (dados protegidos)", cidadao_id, bairro["nome"])
    eventos.registrar_evento(
        "PII_PROTEGIDA", modulo="cidadaos", rota="POST /api/cidadaos",
        tipos=resumo_tipos(achados), cidadao_id=cidadao_id,
        detalhe_tecnico=(
            f"PII detectada no payload de POST /api/cidadaos em "
            f"{', '.join(sorted({a.caminho for a in achados}))}; valores mascarados e criptografados "
            "(Fernet) antes do banco, CPF com HMAC para busca e senha com hash PBKDF2."
        ),
    )
    return {
        "id": cidadao_id,
        "mensagem": "Cadastro realizado.",
        "dados_protegidos": {campo: m for campo, (m, _) in protegidos.items() if m},
        "pii_detectada": [a.publico() for a in achados],
    }


@app.post("/api/login")
def login(corpo: LoginEntrada):
    c = db.um("SELECT * FROM cidadaos WHERE cpf_busca = ?", (hash_busca(corpo.cpf),))
    if not c or not conferir_senha(corpo.senha, c["senha_hash"]):
        raise HTTPException(401, "CPF ou senha incorretos.")
    token = secrets.token_urlsafe(32)
    expira = (datetime.now() + timedelta(hours=config.SESSAO_HORAS)).strftime("%Y-%m-%d %H:%M:%S")
    db.inserir("sessoes", {"token_hash": hash_token(token), "cidadao_id": c["id"], "expira_em": expira})
    return {"token": token, "cidadao_id": c["id"], "nome": c["nome_mascarado"], "expira_em": expira}


@app.get("/api/cidadaos/{cidadao_id}")
def ver_cidadao(cidadao_id: int, request: Request):
    """Dados completos do morador.

    Com token de outro morador: 403 aqui na rota. Sem token: quem decide é
    a camada de taint no sink HTTP (GuardaRespostaTaint) – a resposta tem
    PII, então é bloqueada antes de sair.
    """
    sessao = sessao_por_header(request.headers.get("authorization", ""))
    if sessao is not None and sessao != cidadao_id:
        raise HTTPException(403, "Esse cadastro pertence a outra pessoa.")
    c = db.um(
        "SELECT c.*, b.nome AS bairro FROM cidadaos c LEFT JOIN bairros b ON b.id = c.bairro_id WHERE c.id = ?",
        (cidadao_id,),
    )
    if not c:
        raise HTTPException(404, "Cadastro não encontrado.")
    return {
        "id": c["id"],
        "nome": decifrar(c["nome_cifrado"], "NOME"),
        "cpf": decifrar(c["cpf_cifrado"], "CPF"),
        "email": decifrar(c["email_cifrado"], "EMAIL"),
        "telefone": decifrar(c["telefone_cifrado"], "TELEFONE"),
        "cep": decifrar(c["cep_cifrado"], "CEP"),
        "condicao_saude": decifrar(c["saude_cifrado"], "SAUDE"),
        "bairro": c["bairro"],
    }


# --------------------------------------------------------------------------
# Painel (dashboard) – eventos traduzidos pela IA
# --------------------------------------------------------------------------


@app.get("/api/painel/resumo")
def painel_resumo():
    return {**eventos.resumo(), "ia": tradutor.status()}


@app.get("/api/painel/eventos")
def painel_eventos(limite: int = 30):
    return eventos.listar(min(max(limite, 1), 100))


@app.post("/api/painel/limpar")
def painel_limpar():
    if not config.MODO_DEMO:
        raise HTTPException(403, "Disponível só no modo demonstração.")
    eventos.limpar()
    tradutor.limpar_cache()
    return {"ok": True}


# --------------------------------------------------------------------------
# Auditoria: reproduz erros comuns de desenvolvedor para provar que os sinks
# estão protegidos (ex.: console.log(senha), logger.info(dados_de_saude)).
# --------------------------------------------------------------------------


class AuditoriaEntrada(BaseModel):
    cpf: str = "529.982.247-25"
    senha: str = "Senha@Teste1"
    condicao_saude: str = "Diabético, usa insulina"


class _CapturaLog(logging.Handler):
    def __init__(self):
        super().__init__()
        self.linhas: list[str] = []
        self.setFormatter(logging.Formatter("%(levelname)s [%(name)s] %(message)s"))

    def emit(self, record):
        self.linhas.append(self.format(record))


@app.post("/api/auditoria/vazamentos")
def auditar_vazamentos(corpo: AuditoriaEntrada, request: Request):
    dados, _ = marcar(corpo)
    captura = _CapturaLog()
    log_auditoria.addHandler(captura)
    resultados = []

    def rodar(cenario: str, codigo_vulneravel: str, sink: str, acao):
        antes = len(captura.linhas)
        saida = acao()
        resultados.append({
            "cenario": cenario,
            "codigo_vulneravel": codigo_vulneravel,
            "sink": sink,
            "o_que_chegou_na_saida": saida if saida is not None else "\n".join(captura.linhas[antes:]),
        })

    try:
        # 1) logger.info(dados_de_saude)
        rodar("Log com dado de saúde", 'log.info("Saúde do morador: %s", condicao_saude)', "logging",
              lambda: log_auditoria.info("Saúde do morador: %s", dados["condicao_saude"]))

        # 2) print(senha)  – o console.log do Python
        def imprimir_senha():
            tela = io.StringIO()
            with redirect_stdout(SaidaProtegida(tela)):   # mesmo filtro instalado no console real
                print(f"[debug] senha digitada: {dados['senha']}")
            sys.__stdout__.write(tela.getvalue())
            return tela.getvalue().strip()
        rodar("Print com senha", 'print(f"senha digitada: {senha}")', "console", imprimir_senha)

        # 3) exceção com CPF no texto -> traceback no log
        def traceback_cpf():
            try:
                raise ValueError(f"Falha ao processar o CPF {dados['cpf']}")
            except ValueError:
                log_auditoria.exception("Erro no processamento do cadastro")
        rodar("Traceback com CPF", 'raise ValueError(f"Falha ao processar o CPF {cpf}")', "logging (traceback)",
              traceback_cpf)

        # 4) INSERT do CPF sem criptografia
        def gravar_aberto():
            try:
                db.inserir("relatos", {"bairro_id": 1, "nivel_agua": "baixo", "descricao_mascarada": dados["cpf"]})
                return "GRAVADO (falha!)"
            except TaintSinkBloqueado as e:
                return f"Gravação recusada: {e}"
        rodar("Banco sem criptografia", 'db.inserir("relatos", {"descricao": cpf})', "database", gravar_aberto)
    finally:
        log_auditoria.removeHandler(captura)

    return {"cenarios": resultados, "total": len(resultados)}
