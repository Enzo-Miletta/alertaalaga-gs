"""Mostra como os dados pessoais estão guardados no banco (para a auditoria).

Uso: python scripts/ver_banco.py
"""
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import config  # noqa: E402

con = sqlite3.connect(config.CAMINHO_DB)
con.row_factory = sqlite3.Row
print(f"Banco: {config.CAMINHO_DB.name}\n")
print("Tabela cidadaos (o que está gravado de fato):")
for c in con.execute("SELECT * FROM cidadaos ORDER BY id LIMIT 3"):
    print(f"  id {c['id']}")
    for campo in ("nome", "cpf", "email", "telefone", "saude"):
        print(f"    {campo:<9} mascarado: {c[campo + '_mascarado'] or '-':<26} cifrado: {(c[campo + '_cifrado'] or '-')[:34]}...")
    print(f"    cpf_busca (HMAC): {c['cpf_busca'][:40]}...")
    print(f"    senha_hash:       {c['senha_hash'][:58]}...")
print("\nTabela relatos:")
for r in con.execute("SELECT id, descricao_mascarada, substr(descricao_cifrada, 1, 30) AS cif FROM relatos LIMIT 3"):
    print(f"  id {r['id']}  publico: {r['descricao_mascarada']}")
    print(f"        cifrado: {r['cif']}...")
