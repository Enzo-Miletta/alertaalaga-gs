"""Motor de parsing de PII.

Percorre qualquer estrutura JSON (dict, list, str, números) e devolve a
lista de achados, cada um com o CAMINHO do dado no payload
(ex.: $.contato.telefone), o TIPO e a versão MASCARADA.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from .detectores import TIPOS, encontrar_no_texto, tipo_por_chave


@dataclass
class Achado:
    tipo: str
    caminho: str
    mascarado: str
    origem: str  # "chave" (pelo nome do campo) ou "conteudo" (regex no texto)
    valor: str = field(repr=False)  # valor original: só existe em memória

    @property
    def sensivel(self) -> bool:
        return TIPOS[self.tipo].sensivel

    def publico(self) -> dict:
        """Versão segura para devolver na API ou gravar em log (sem o valor)."""
        return {
            "tipo": self.tipo,
            "caminho": self.caminho,
            "mascarado": self.mascarado,
            "origem": self.origem,
            "sensivel": self.sensivel,
        }


def mascarar_valor(tipo: str, valor: Any) -> str:
    return TIPOS[tipo].mascara(str(valor))


def escanear_texto(texto: str, caminho: str = "$") -> list[Achado]:
    return [
        Achado(tipo, caminho, mascarar_valor(tipo, texto[i:f]), "conteudo", texto[i:f])
        for i, f, tipo in encontrar_no_texto(texto)
    ]


def mascarar_texto(texto: str) -> tuple[str, list[Achado]]:
    """Troca cada PII encontrada no texto pela sua máscara."""
    achados = escanear_texto(texto)
    saida, ultimo = [], 0
    for i, f, tipo in encontrar_no_texto(texto):
        saida.append(texto[ultimo:i])
        saida.append(mascarar_valor(tipo, texto[i:f]))
        ultimo = f
    saida.append(texto[ultimo:])
    return "".join(saida), achados


def _escanear(dados: Any, caminho: str, chave: str | None, achados: list[Achado]) -> Any:
    """Escaneia recursivamente e devolve a cópia mascarada do nó."""
    if isinstance(dados, dict):
        return {k: _escanear(v, f"{caminho}.{k}", str(k), achados) for k, v in dados.items()}
    if isinstance(dados, list):
        return [_escanear(v, f"{caminho}[{i}]", chave, achados) for i, v in enumerate(dados)]
    if dados is None or dados == "":
        return dados

    tipo_chave = tipo_por_chave(chave) if chave else None

    if isinstance(dados, str):
        no_texto = escanear_texto(dados, caminho)
        # Campo com nome de dado pessoal: o valor inteiro é PII.
        # Ex.: {"documento": "12.345.678-9"} vira RG (o conteúdo decide o tipo).
        if tipo_chave:
            tipo = tipo_chave
            if tipo_chave == "CPF" and len(no_texto) == 1 and no_texto[0].tipo != "CPF":
                tipo = no_texto[0].tipo
            achados.append(Achado(tipo, caminho, mascarar_valor(tipo, dados), "chave", dados))
            return mascarar_valor(tipo, dados)
        # Texto livre (ex.: descrição de um relato): mascara só os trechos.
        if no_texto:
            achados.extend(no_texto)
            return mascarar_texto(dados)[0]
        return dados

    # Números e booleanos só viram PII se a chave indicar (ex.: "cpf": 52998224725).
    if tipo_chave and not isinstance(dados, bool) or tipo_chave == "SAUDE":
        achados.append(Achado(tipo_chave, caminho, mascarar_valor(tipo_chave, dados), "chave", str(dados)))
        return mascarar_valor(tipo_chave, dados)
    return dados


def escanear(dados: Any) -> list[Achado]:
    achados: list[Achado] = []
    _escanear(copy.deepcopy(dados), "$", None, achados)
    return achados


def mascarar(dados: Any) -> tuple[Any, list[Achado]]:
    """Devolve (cópia mascarada do payload, achados)."""
    achados: list[Achado] = []
    mascarado = _escanear(copy.deepcopy(dados), "$", None, achados)
    return mascarado, achados


def resumo_tipos(achados: list[Achado]) -> list[str]:
    return sorted({a.tipo for a in achados})
