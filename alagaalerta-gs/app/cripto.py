"""Proteção dos dados antes de gravar: criptografia, hash e máscara.

Tudo o que sai daqui é do tipo Protegido. O banco só aceita valores
Protegido (ou valores comuns sem PII): é assim que o sink do banco sabe
que o dado passou pela camada de proteção.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets

from cryptography.fernet import Fernet, InvalidToken

from . import config
from .pii.detectores import so_digitos
from .pii.parser import mascarar_valor
from .taint.registro import contaminar

_fernet = Fernet(config.CHAVE_FERNET)


class Protegido(str):
    """Valor já mascarado, criptografado ou com hash: pode ir para o banco."""


def cifrar(valor: str) -> Protegido:
    return Protegido(_fernet.encrypt(str(valor).encode()).decode())


def decifrar(token: str | None, tipo: str, caminho: str = "banco"):
    """Descriptografa e devolve o valor JÁ CONTAMINADO (TaintedStr)."""
    if not token:
        return None
    try:
        valor = _fernet.decrypt(token.encode()).decode()
    except InvalidToken:
        return None
    return contaminar(valor, tipo, caminho)


def mascara(tipo: str, valor: str) -> Protegido:
    return Protegido(mascarar_valor(tipo, valor))


def proteger(tipo: str, valor: str | None) -> tuple[Protegido | None, Protegido | None]:
    """(versão mascarada para exibir, versão criptografada para guardar)."""
    if valor in (None, ""):
        return None, None
    return mascara(tipo, valor), cifrar(valor)


def hash_busca(valor: str) -> Protegido:
    """HMAC do CPF (só dígitos): permite achar o cidadão no login sem guardar o CPF aberto."""
    return Protegido(hmac.new(config.SEGREDO_HMAC, so_digitos(valor).encode(), hashlib.sha256).hexdigest())


def hash_senha(senha: str) -> Protegido:
    sal = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", str(senha).encode(), bytes.fromhex(sal), 200_000).hex()
    return Protegido(f"pbkdf2_sha256$200000${sal}${h}")


def conferir_senha(senha: str, guardado: str) -> bool:
    try:
        _, iteracoes, sal, h = guardado.split("$")
    except ValueError:
        return False
    calc = hashlib.pbkdf2_hmac("sha256", str(senha).encode(), bytes.fromhex(sal), int(iteracoes)).hex()
    return hmac.compare_digest(calc, h)


def hash_token(token: str) -> Protegido:
    return Protegido(hashlib.sha256(token.encode()).hexdigest())
