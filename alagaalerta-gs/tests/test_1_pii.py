"""Entregável 1 – Mapeamento de PII (motor de parsing)."""
from app.pii.detectores import cpf_valido
from app.pii.parser import escanear, mascarar


def tipos(achados):
    return sorted(a.tipo for a in achados)


def test_exemplo_do_professor_documento_cpf():
    mascarado, achados = mascarar({"documento": "123.456.789-00"})
    assert mascarado == {"documento": "***.456.***-00"}
    assert achados[0].tipo == "CPF" and achados[0].caminho == "$.documento"


def test_campos_sensiveis_pela_chave():
    payload = {
        "nome": "Maria Aparecida da Silva",
        "cpf": "529.982.247-25",
        "rg": "12.345.678-9",
        "email": "maria@exemplo.com.br",
        "telefone": "(11) 98765-4321",
        "senha": "Segredo@2026",
        "condicao_saude": "Usa oxigênio em casa",
        "laudo_medico": "CID-10 J44",
    }
    mascarado, achados = mascarar(payload)
    assert tipos(achados) == ["CPF", "EMAIL", "NOME", "RG", "SAUDE", "SAUDE", "SENHA", "TELEFONE"]
    assert mascarado["cpf"] == "***.982.***-25"
    assert mascarado["rg"] == "**.***.**8-9"
    assert mascarado["email"] == "m***@exemplo.com.br"
    assert mascarado["telefone"] == "(11) *****-4321"
    assert mascarado["senha"] == "[SENHA REMOVIDA]"
    assert mascarado["condicao_saude"] == mascarado["laudo_medico"] == "[dado de saúde protegido]"
    assert "Segredo@2026" not in str(mascarado)


def test_pii_no_meio_de_texto_livre():
    relato = {"descricao": "Água no joelho. Minha mãe é cadeirante, liga 11 99888-7766 ou joao@uol.com.br"}
    mascarado, achados = mascarar(relato)
    assert tipos(achados) == ["EMAIL", "SAUDE", "TELEFONE"]
    texto = mascarado["descricao"]
    assert "99888-7766" not in texto and "joao@" not in texto and "cadeirante" not in texto
    assert "(11) *****-7766" in texto and "Água no joelho" in texto


def test_caminho_em_json_aninhado():
    achados = escanear({"relato": {"contato": [{"telefone": "(11) 91234-5678"}]}})
    assert achados[0].caminho == "$.relato.contato[0].telefone"


def test_documento_com_rg_vira_rg():
    _, achados = mascarar({"documento": "12.345.678-X"})
    assert achados[0].tipo == "RG"


def test_cpf_sem_formatacao_exige_digito_verificador():
    assert tipos(escanear({"obs": "cpf 52998224725"})) == ["CPF"]
    assert escanear({"obs": "protocolo 12345678900"}) == []  # DV inválido: não é CPF


def test_dados_do_sensor_nao_sao_pii():
    leitura = {"sensor": "ESP32-PANT-01", "distancia_cm": 123.5, "timestamp": 1731456000,
               "bairro": "Jardim Pantanal", "criado_em": "2026-11-12 22:03:01"}
    assert escanear(leitura) == []


def test_validacao_cpf():
    assert cpf_valido("529.982.247-25")
    assert not cpf_valido("123.456.789-00")
    assert not cpf_valido("111.111.111-11")
