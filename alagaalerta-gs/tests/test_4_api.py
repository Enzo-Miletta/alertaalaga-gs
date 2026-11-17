"""Testes de ponta a ponta pela API (o que aparece no vídeo do dashboard)."""
import json

from fastapi.testclient import TestClient

from app import db
from app.main import app
from conftest import MORADOR, arquivo_log

VALORES_CRUS = [MORADOR["cpf"], "52998224725", MORADOR["email"], MORADOR["senha"],
                "98765-4321", "Aparecida", "oxigênio", "08150-000"]


def test_cadastro_devolve_so_dados_mascarados(cliente):
    r = cliente.post("/api/cidadaos", json=MORADOR)
    assert r.status_code == 201
    corpo = r.text
    for valor in VALORES_CRUS:
        assert valor not in corpo
    assert r.json()["dados_protegidos"]["cpf"] == "***.982.***-25"


def test_nada_em_texto_claro_no_banco_nem_no_log(cliente, morador):
    banco = db._caminho.read_bytes()
    log = arquivo_log().read_text(encoding="utf-8")
    for valor in VALORES_CRUS:
        assert valor.encode() not in banco, f"{valor} aberto no banco"
        assert valor not in log, f"{valor} aberto no log"


def test_ler_cadastro_sem_login_e_bloqueado(cliente, morador):
    r = cliente.get(f"/api/cidadaos/{morador['id']}")
    assert r.status_code == 403
    assert r.json()["erro"] == "TAINT_SINK_BLOCKED"
    assert MORADOR["cpf"] not in r.text
    evento = cliente.get("/api/painel/eventos").json()[0]
    assert evento["codigo"] == "HTTP_TAINT_SINK_BLOCKED" and evento["farol"] == "VERMELHO"


def test_dono_logado_ve_os_proprios_dados(cliente, morador):
    token = cliente.post("/api/login", json={"cpf": "52998224725", "senha": MORADOR["senha"]}).json()["token"]
    r = cliente.get(f"/api/cidadaos/{morador['id']}", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.json()["cpf"] == MORADOR["cpf"]


def test_token_de_outro_morador_nao_serve(cliente, morador):
    outro = {**MORADOR, "cpf": "111.444.777-35", "email": "outro@exemplo.com.br"}
    cliente.post("/api/cidadaos", json=outro)
    token = cliente.post("/api/login", json={"cpf": outro["cpf"], "senha": outro["senha"]}).json()["token"]
    r = cliente.get(f"/api/cidadaos/{morador['id']}", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403


def test_erro_com_cpf_nao_estoura_na_tela(cliente):
    r = cliente.post("/api/cidadaos", json={**MORADOR, "cpf": "123.456.789-00"})
    assert r.status_code == 400
    assert "123.456.789-00" not in r.text
    assert "[PII:CPF bloqueado]" in r.json()["mensagem"]
    assert cliente.get("/api/painel/eventos").json()[0]["codigo"] == "ERRO_PII_SANITIZADO"


def test_erro_500_inesperado_tambem_e_sanitizado(cliente):
    def quebra():
        raise RuntimeError(f"falha ao ler {MORADOR['cpf']}")

    app.add_api_route("/api/teste/quebra", quebra)
    try:
        with TestClient(app, raise_server_exceptions=False) as c:
            r = c.get("/api/teste/quebra")
        assert r.status_code == 500
        assert MORADOR["cpf"] not in r.text
    finally:
        app.router.routes = [rt for rt in app.router.routes if getattr(rt, "path", "") != "/api/teste/quebra"]


def test_validacao_nao_ecoa_a_senha(cliente):
    r = cliente.post("/api/cidadaos", json={**MORADOR, "senha": "ab#12"})  # curta demais
    assert r.status_code == 422
    assert "ab#12" not in r.text


def test_relato_mascara_texto_livre(cliente):
    r = cliente.post("/api/relatos", json={
        "bairro": "Jardim Romano", "nivel_agua": "alto", "precisa_resgate": True,
        "descricao": "Rua alagada, minha avó é cadeirante. Liga 11 99888-7766",
    })
    assert r.status_code == 201
    assert "99888-7766" not in r.text and "cadeirante" not in r.text
    publicos = cliente.get("/api/relatos").json()
    assert "(11) *****-7766" in publicos[0]["descricao"]


def test_sensor_esp32_gera_alerta(cliente):
    r = cliente.post("/api/sensores/ESP32-PANT-01/leituras", json={"distancia_cm": 105})
    assert r.json() == {"sensor": "ESP32-PANT-01", "nivel_cm": 95.0, "status": "CRITICO"}
    assert cliente.get("/api/alertas").json()[0]["nivel"] == "CRITICO"


def test_auditoria_de_vazamentos(cliente):
    corpo = {"cpf": "111.444.777-35", "senha": "Teste@9876", "condicao_saude": "Diabético, usa insulina"}
    r = cliente.post("/api/auditoria/vazamentos", json=corpo)
    assert r.status_code == 200
    texto = json.dumps(r.json(), ensure_ascii=False)
    for valor in corpo.values():
        assert valor not in texto
    assert r.json()["total"] == 4


def test_painel_resumo(cliente, morador):
    cliente.get(f"/api/cidadaos/{morador['id']}")
    resumo = cliente.get("/api/painel/resumo").json()
    assert resumo["farol_geral"] == "VERMELHO"
    assert resumo["contagem_24h"]["VERDE"] >= 1
