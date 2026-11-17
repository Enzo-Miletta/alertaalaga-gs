"""Auditoria de vazamento de PII do AlagaAlerta.

Roda o fluxo completo contra a API em execução, com um morador de teste
gerado na hora, e depois procura os dados crus desse morador no banco
(dados/alagaalerta.db) e no log (logs/alagaalerta.log).

Uso (com o servidor rodando em outro terminal):
    python scripts/auditoria.py
    python scripts/auditoria.py --url http://localhost:8000
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from datetime import datetime
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import config  # noqa: E402
from app.pii.parser import mascarar_valor  # noqa: E402


def gerar_cpf() -> str:
    n = [random.randint(0, 9) for _ in range(9)]
    for tam in (9, 10):
        soma = sum(d * (tam + 1 - i) for i, d in enumerate(n[:tam]))
        n.append((soma * 10) % 11 % 10)
    s = "".join(map(str, n))
    return f"{s[:3]}.{s[3:6]}.{s[6:9]}-{s[9:]}"


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--url", default="http://localhost:8000")
    url = p.parse_args().url.rstrip("/")
    sufixo = random.randint(1000, 9999)
    morador = {
        "nome": f"Auditoria Teste {sufixo} Silva",
        "cpf": gerar_cpf(),
        "email": f"auditoria{sufixo}@exemplo.com.br",
        "telefone": f"(11) 9{random.randint(1000, 9999)}-{random.randint(1000, 9999)}",
        "senha": f"Audit@{sufixo}x",
        "bairro": "Jardim Pantanal",
        "cep": f"08{random.randint(100, 999)}-{random.randint(100, 999)}",
        "condicao_saude": f"Hemodiálise às terças (teste {sufixo})",
    }
    telefone_relato = f"11 9{random.randint(1000, 9999)}-{random.randint(1000, 9999)}"
    crus = {
        "CPF": morador["cpf"], "nome": morador["nome"], "e-mail": morador["email"],
        "telefone": morador["telefone"], "senha": morador["senha"], "CEP": morador["cep"],
        "saude": morador["condicao_saude"], "telefone do relato": telefone_relato,
    }
    resultados: list[tuple[str, bool, str]] = []

    def checar(nome: str, ok: bool, detalhe: str = "") -> None:
        resultados.append((nome, ok, detalhe))
        print(f"  [{'OK' if ok else 'FALHA'}] {nome}" + (f"  ->  {detalhe}" if detalhe else ""))

    def sem_crus(texto: str) -> bool:
        return not any(v in texto for v in crus.values())

    with httpx.Client(base_url=url, timeout=30) as c:
        print(f"\nAUDITORIA DE PII - AlagaAlerta - {datetime.now():%d/%m/%Y %H:%M:%S}")
        print(f"API: {url}")
        print(f"Morador de teste: CPF {mascarar_valor('CPF', morador['cpf'])}, "
              f"e-mail {mascarar_valor('EMAIL', morador['email'])}\n")

        print("1. Mapeamento de PII (entrada)")
        r = c.post("/api/cidadaos", json=morador)
        tipos = sorted({a["tipo"] for a in r.json().get("pii_detectada", [])})
        checar("Cadastro aceito e PII detectada", r.status_code == 201, f"tipos: {', '.join(tipos)}")
        checar("Resposta do cadastro só com dados mascarados", sem_crus(r.text),
               f"cpf na resposta: {r.json().get('dados_protegidos', {}).get('cpf')}")
        cid = r.json().get("id")
        r = c.post("/api/relatos", json={
            "bairro": "Jardim Romano", "nivel_agua": "alto", "precisa_resgate": True,
            "descricao": f"Água entrando em casa, meu pai é cadeirante. Liga {telefone_relato}",
        })
        checar("Relato com texto livre mascarado", r.status_code == 201 and sem_crus(r.text),
               r.json().get("descricao_publica", "")[:70])

        print("\n2. Taint Analysis (saídas)")
        r = c.get(f"/api/cidadaos/{cid}")
        checar("GET sem login bloqueado no sink HTTP",
               r.status_code == 403 and r.json().get("erro") == "TAINT_SINK_BLOCKED" and sem_crus(r.text),
               f"HTTP {r.status_code} {r.json().get('erro')}")
        token = c.post("/api/login", json={"cpf": morador["cpf"], "senha": morador["senha"]}).json().get("token")
        r = c.get(f"/api/cidadaos/{cid}", headers={"Authorization": f"Bearer {token}"})
        checar("GET com login do dono liberado", r.status_code == 200 and r.json().get("cpf") == morador["cpf"],
               f"HTTP {r.status_code}")
        r = c.post("/api/cidadaos", json={**morador, "cpf": "123.456.789-00", "email": "x" + morador["email"]})
        checar("Erro com CPF sanitizado antes da tela", r.status_code == 400 and "123.456.789-00" not in r.text,
               r.json().get("mensagem", ""))
        r = c.post("/api/auditoria/vazamentos", json={
            "cpf": morador["cpf"], "senha": morador["senha"], "condicao_saude": morador["condicao_saude"]})
        for cen in r.json().get("cenarios", []):
            saida = cen["o_que_chegou_na_saida"]
            checar(f"{cen['cenario']} ({cen['sink']})", sem_crus(saida), saida.splitlines()[-1][:80])

        print("\n3. Varredura dos arquivos (dado cru não pode aparecer)")
        time.sleep(0.5)
        banco = config.CAMINHO_DB.read_bytes() if config.CAMINHO_DB.exists() else b""
        log = config.ARQUIVO_LOG.read_text(encoding="utf-8") if config.ARQUIVO_LOG.exists() else ""
        if not banco or not log:
            checar("Arquivos encontrados", False, "rode este script na mesma pasta do servidor")
        for nome, valor in crus.items():
            n_db, n_log = banco.count(valor.encode()), log.count(valor)
            checar(f"{nome:<18} banco: {n_db}  log: {n_log}", n_db == 0 and n_log == 0)

        print("\n4. Tradução via IA (painel)")
        fim = time.time() + 40
        while True:
            evs = c.get("/api/painel/eventos?limite=20").json()
            pendentes = [e for e in evs if not e["mensagem_cidadao"]]
            if not pendentes or time.time() > fim:
                break
            time.sleep(2)
        origens = sorted({e["origem_mensagem"] or "pendente" for e in evs})
        checar("Eventos traduzidos para o cidadão", not pendentes, f"origem: {', '.join(origens)}")
        checar("Painel sem dado cru", sem_crus(json.dumps(evs, ensure_ascii=False)))
        for e in evs[:3]:
            print(f"      {e['farol']:<8} {e['codigo']:<24} {(e['mensagem_cidadao'] or '')[:90]}")

    falhas = [r for r in resultados if not r[1]]
    print(f"\nRESULTADO: {len(resultados) - len(falhas)}/{len(resultados)} verificações OK"
          + (" - NENHUM VAZAMENTO ENCONTRADO" if not falhas else " - VERIFICAR FALHAS ACIMA"))
    return 1 if falhas else 0


if __name__ == "__main__":
    raise SystemExit(main())
