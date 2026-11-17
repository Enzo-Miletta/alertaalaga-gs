"""Detectores de PII (Personal Identifiable Information).

Dois jeitos de reconhecer um dado pessoal:

1. Pela CHAVE do campo no JSON (ex.: "cpf", "senha", "condicao_saude").
2. Pelo CONTEÚDO do texto, com expressões regulares e, quando existe,
   uma regra de validação (ex.: dígitos verificadores do CPF). É isso que
   pega um telefone ou um CPF escrito no meio de um texto livre.

Cada tipo tem uma função de máscara que mantém só o mínimo necessário
para o cidadão reconhecer o próprio dado (ex.: ***.456.***-00).
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Callable, Optional

# --------------------------------------------------------------------------
# Utilitários e validações
# --------------------------------------------------------------------------


def so_digitos(valor: str) -> str:
    return re.sub(r"\D", "", str(valor))


def cpf_valido(cpf: str) -> bool:
    """Confere os dois dígitos verificadores do CPF."""
    d = so_digitos(cpf)
    if len(d) != 11 or d == d[0] * 11:
        return False
    for n in (9, 10):
        soma = sum(int(d[i]) * (n + 1 - i) for i in range(n))
        if (soma * 10) % 11 % 10 != int(d[n]):
            return False
    return True


def normalizar_chave(chave: str) -> str:
    """'Condição de Saúde' -> 'condicao_de_saude'."""
    sem_acento = unicodedata.normalize("NFKD", str(chave))
    sem_acento = "".join(c for c in sem_acento if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]+", "_", sem_acento.lower()).strip("_")


# --------------------------------------------------------------------------
# Máscaras
# --------------------------------------------------------------------------


def mascarar_cpf(v: str) -> str:
    d = so_digitos(v)
    if len(d) != 11:
        return "***.***.***-**"
    return f"***.{d[3:6]}.***-{d[9:]}"


def mascarar_rg(v: str) -> str:
    d = re.sub(r"[^0-9Xx]", "", str(v))
    if len(d) < 2:
        return "**.***.***-*"
    return f"**.***.**{d[-2]}-{d[-1]}"


def mascarar_email(v: str) -> str:
    usuario, _, dominio = str(v).partition("@")
    if not dominio:
        return "***@***"
    return f"{usuario[:1]}***@{dominio}"


def mascarar_telefone(v: str) -> str:
    d = so_digitos(v)
    if len(d) in (12, 13) and d.startswith("55"):
        d = d[2:]
    if len(d) < 6:
        return "(**) *****-****"
    return f"({d[:2]}) *****-{d[-4:]}"


def mascarar_cep(v: str) -> str:
    d = so_digitos(v)
    return f"{d[:2]}***-***" if len(d) == 8 else "*****-***"


def mascarar_cns(v: str) -> str:
    d = so_digitos(v)
    return f"*** **** **** {d[-4:]}" if len(d) >= 4 else "*** **** **** ****"


def mascarar_nome(v: str) -> str:
    conectores = {"da", "de", "do", "das", "dos", "e"}
    partes = []
    for p in str(v).split():
        partes.append(p if p.lower() in conectores else f"{p[0]}***")
    return " ".join(partes) or "***"


def mascarar_endereco(v: str) -> str:
    primeira = str(v).split()[0] if str(v).split() else ""
    tipos = {"rua", "r.", "av", "av.", "avenida", "travessa", "estrada", "alameda", "praça"}
    return f"{primeira} *** (protegido)" if primeira.lower() in tipos else "[endereço protegido]"


def mascarar_data(v: str) -> str:
    ano = re.search(r"(19|20)\d{2}", str(v))
    return f"**/**/{ano.group(0)}" if ano else "**/**/****"


def mascarar_senha(_: str) -> str:
    return "[SENHA REMOVIDA]"


def mascarar_saude(_: str) -> str:
    return "[dado de saúde protegido]"


# --------------------------------------------------------------------------
# Catálogo de tipos
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class TipoPII:
    nome: str
    descricao: str
    mascara: Callable[[str], str]
    sensivel: bool = False  # dado pessoal SENSÍVEL (LGPD, art. 5º, II)


TIPOS: dict[str, TipoPII] = {
    "CPF": TipoPII("CPF", "CPF", mascarar_cpf),
    "RG": TipoPII("RG", "RG", mascarar_rg),
    "CNS": TipoPII("CNS", "cartão do SUS", mascarar_cns, sensivel=True),
    "EMAIL": TipoPII("EMAIL", "e-mail", mascarar_email),
    "TELEFONE": TipoPII("TELEFONE", "telefone", mascarar_telefone),
    "CEP": TipoPII("CEP", "CEP", mascarar_cep),
    "NOME": TipoPII("NOME", "nome", mascarar_nome),
    "ENDERECO": TipoPII("ENDERECO", "endereço", mascarar_endereco),
    "DATA_NASCIMENTO": TipoPII("DATA_NASCIMENTO", "data de nascimento", mascarar_data),
    "SENHA": TipoPII("SENHA", "senha", mascarar_senha),
    "SAUDE": TipoPII("SAUDE", "informação de saúde", mascarar_saude, sensivel=True),
}

# Regras por CHAVE do JSON (a chave já normalizada por normalizar_chave).
REGRAS_CHAVE: list[tuple[str, re.Pattern]] = [
    ("SENHA", re.compile(r"(senha|password|passwd|pwd|secret)")),
    ("CPF", re.compile(r"(^|_)(cpf|documento|doc)($|_)")),
    ("RG", re.compile(r"(^|_)rg($|_)")),
    ("CNS", re.compile(r"(^|_)(cns|cartao_sus|cartaosus)($|_)")),
    ("EMAIL", re.compile(r"(^|_)e_?mail($|_)")),
    ("TELEFONE", re.compile(r"(telefone|celular|(^|_)fone($|_)|whatsapp)")),
    ("NOME", re.compile(r"(^|_)(nome|nome_completo|responsavel)($|_)")),
    ("ENDERECO", re.compile(r"(endereco|logradouro|(^|_)rua($|_)|residencia)")),
    ("CEP", re.compile(r"(^|_)cep($|_)")),
    ("DATA_NASCIMENTO", re.compile(r"(nascimento|data_nasc|dt_nasc)")),
    ("SAUDE", re.compile(
        r"(saude|laudo|diagnostico|medicament|deficiencia|(^|_)cid($|_)|"
        r"condicao_medica|alergia|doenca|tratamento)"
    )),
]

# Regras por CONTEÚDO: (tipo, regex, validação opcional).
# Ordem importa: quando dois achados se sobrepõem, vale o primeiro.
REGRAS_CONTEUDO: list[tuple[str, re.Pattern, Optional[Callable[[str], bool]]]] = [
    # CPF formatado (000.000.000-00): sempre tratado como PII, mesmo com
    # dígito verificador errado (pode ser erro de digitação de um CPF real).
    ("CPF", re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)"), None),
    # CPF só com números: exige DV válido para não confundir com outros números.
    ("CPF", re.compile(r"(?<!\d)\d{11}(?!\d)"), cpf_valido),
    ("RG", re.compile(r"(?<![\d.])\d{1,2}\.\d{3}\.\d{3}-[\dXx](?![\w])"), None),
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"), None),
    ("TELEFONE", re.compile(
        r"(?<![\d*])(?:\+?55\s?)?(?:\(\d{2}\)\s?|\d{2}[\s.-])9?\d{4}[\s.-]?\d{4}(?!\d)"
    ), None),
    ("CEP", re.compile(r"(?<!\d)\d{5}-\d{3}(?!\d)"), None),
    ("SAUDE", re.compile(
        r"\b(diab[eé]tic[oa]s?|diabetes|insulina|hipertens[aã]o|hipertens[oa]s?|"
        r"press[aã]o alta|oxig[eê]nio|cadeirante|cadeira de rodas|"
        r"defici[eê]ncia|deficiente|gestante|gr[aá]vida|hemodi[aá]lise|"
        r"di[aá]lise|marca-?passo|card[ií]ac[oa]|asma|asm[aá]tic[oa]|"
        r"epilepsia|epil[eé]ptic[oa]|c[aâ]ncer|quimioterapia|hiv|acamad[oa]|"
        r"laudos?|cid-?10|autismo|autista|alzheimer|rem[eé]dio controlado)\b",
        re.IGNORECASE,
    ), None),
]


def tipo_por_chave(chave: str) -> Optional[str]:
    k = normalizar_chave(chave)
    for tipo, regra in REGRAS_CHAVE:
        if regra.search(k):
            return tipo
    return None


def encontrar_no_texto(texto: str) -> list[tuple[int, int, str]]:
    """Retorna (início, fim, tipo) de cada PII encontrada no texto."""
    achados: list[tuple[int, int, str]] = []
    ocupado: list[tuple[int, int]] = []
    for tipo, regex, validar in REGRAS_CONTEUDO:
        for m in regex.finditer(texto):
            ini, fim = m.span()
            if validar and not validar(m.group(0)):
                continue
            if any(ini < f and fim > i for i, f in ocupado):
                continue
            ocupado.append((ini, fim))
            achados.append((ini, fim, tipo))
    return sorted(achados)
