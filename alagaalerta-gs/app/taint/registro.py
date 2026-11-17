"""Marcação de dados contaminados (taint) e registro de rastreamento.

Taint Analysis acompanha o dado desde a ENTRADA (source) até a SAÍDA
(sink). Aqui ficam as duas formas de "carregar a marca" do dado:

* TaintedStr: uma string que sabe que é PII (tipo + caminho de origem).
  Concatenações e fatias continuam marcadas (propagação explícita).
* RegistroTaint: guarda, em memória, todo valor que entrou como PII.
  Assim, mesmo que o dado perca a marca (ex.: dentro de um f-string), a
  camada de saída ainda o reconhece pelo conteúdo (propagação implícita).
"""
from __future__ import annotations

import re
import threading
from typing import Iterable

from ..pii.detectores import TIPOS, so_digitos
from ..pii.parser import Achado


class TaintedStr(str):
    """String contaminada: carrega o tipo de PII e o caminho de origem."""

    tipo: str
    caminho: str

    def __new__(cls, valor: str, tipo: str, caminho: str = "?"):
        obj = super().__new__(cls, valor)
        obj.tipo = tipo
        obj.caminho = caminho
        return obj

    @property
    def mascarado(self) -> str:
        return TIPOS[self.tipo].mascara(str(self))

    # --- propagação: o resultado de operações continua contaminado -------
    def __add__(self, outro):
        return TaintedStr(str.__add__(self, outro), self.tipo, self.caminho)

    def __radd__(self, outro):
        return TaintedStr(str(outro) + str(self), self.tipo, self.caminho)

    def __getitem__(self, chave):
        return TaintedStr(str.__getitem__(self, chave), self.tipo, self.caminho)

    def upper(self):
        return TaintedStr(str.upper(self), self.tipo, self.caminho)

    def lower(self):
        return TaintedStr(str.lower(self), self.tipo, self.caminho)

    def strip(self, *a):
        return TaintedStr(str.strip(self, *a), self.tipo, self.caminho)

    def __repr__(self) -> str:  # repr() nunca mostra o valor real
        return f"<TaintedStr {self.tipo} {self.mascarado}>"


def esta_contaminado(valor) -> bool:
    return isinstance(valor, TaintedStr)


class RegistroTaint:
    """Conjunto de valores PII vistos pelo sistema (somente em memória)."""

    TAMANHO_MINIMO = 4  # evita marcar pedaços curtos demais (ex.: "Ana")

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._valores: dict[str, str] = {}  # forma do valor -> tipo
        self._regex: re.Pattern | None = None

    def registrar(self, valor: str, tipo: str) -> None:
        valor = str(valor).strip()
        formas = {valor}
        if tipo in {"CPF", "RG", "TELEFONE", "CEP", "CNS"}:
            d = so_digitos(valor)
            if len(d) >= 8:
                formas.add(d)
        with self._lock:
            for forma in formas:
                if len(forma) >= self.TAMANHO_MINIMO and forma not in self._valores:
                    self._valores[forma] = tipo
                    self._regex = None

    def registrar_achados(self, achados: Iterable[Achado]) -> None:
        for a in achados:
            self.registrar(a.valor, a.tipo)

    def _compilar(self) -> re.Pattern | None:
        with self._lock:
            if self._regex is None and self._valores:
                formas = sorted(self._valores, key=len, reverse=True)
                self._regex = re.compile(
                    r"(?<![\w])(?:" + "|".join(re.escape(f) for f in formas) + r")(?![\w])"
                )
            return self._regex

    def encontrar(self, texto: str) -> list[tuple[int, int, str]]:
        regex = self._compilar()
        if not regex or not texto:
            return []
        return [(m.start(), m.end(), self._valores[m.group(0)]) for m in regex.finditer(texto)]

    def __len__(self) -> int:
        return len(self._valores)

    def limpar(self) -> None:
        with self._lock:
            self._valores.clear()
            self._regex = None


registro = RegistroTaint()


def contaminar(valor: str, tipo: str, caminho: str = "?") -> TaintedStr:
    """Marca o valor como PII e o adiciona ao registro de rastreamento."""
    registro.registrar(valor, tipo)
    return TaintedStr(str(valor), tipo, caminho)


def contaminar_payload(dados, achados: list[Achado]):
    """Troca, no payload, cada valor PII (achado pela chave) por TaintedStr.

    Textos livres com PII no meio (ex.: descrição com telefone) também
    viram TaintedStr: a variável inteira passa a ser considerada contaminada.
    """
    registro.registrar_achados(achados)
    por_caminho: dict[str, str] = {}
    for a in achados:
        por_caminho.setdefault(a.caminho, a.tipo)

    def _marcar(no, caminho):
        if isinstance(no, dict):
            return {k: _marcar(v, f"{caminho}.{k}") for k, v in no.items()}
        if isinstance(no, list):
            return [_marcar(v, f"{caminho}[{i}]") for i, v in enumerate(no)]
        if isinstance(no, str) and caminho in por_caminho:
            return TaintedStr(no, por_caminho[caminho], caminho)
        return no

    return _marcar(dados, "$")
