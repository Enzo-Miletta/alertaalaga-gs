# AlagaAlerta – Proteção de dados pessoais (Global Solution · Engenharia de Software)

O AlagaAlerta monitora chuvas e alagamentos em São Paulo: sensores ultrassônicos no ESP32 medem o nível da água em bueiros e córregos, o backend gera alertas por bairro e o cidadão vê os pontos de risco e envia relatos.

Este repositório traz o backend (Python + FastAPI) com os três pontos pedidos na GS:

| Ponto da GS | O que foi implementado | Onde está |
|---|---|---|
| **1. Mapeamento de PII (motor de parsing)** | Middleware que intercepta todo JSON recebido, encontra PII por regex/validação (CPF com dígito verificador, RG, e-mail, telefone, CEP, nome, senha, saúde) e mascara ou criptografa antes de log e banco (`***.456.***-00`) | `app/pii/detectores.py`, `app/pii/parser.py`, `app/pii/middleware.py`, `app/cripto.py` |
| **2. Taint Analysis** | O dado marcado na entrada (source) é rastreado até as saídas (sinks). Log, `print`, traceback, resposta HTTP sem login, mensagem de erro, banco e prompt da IA são bloqueados ou mascarados | `app/taint/registro.py`, `app/taint/sinks.py`, `app/taint/eventos.py` |
| **3. Tradução via IA (Risco Cidadão)** | Cada bloqueio vira um evento técnico. O backend monta um prompt dinâmico (sem PII) e o Gemini traduz para linguagem simples. O dashboard mostra um farol verde/amarelo/vermelho com a mensagem | `app/ia/tradutor.py`, `app/static/` |

## Arquitetura

```mermaid
flowchart LR
    A[App / ESP32] -->|JSON| B[MiddlewarePII<br/>regex + validação]
    B -->|marca PII<br/>registro de taint| C[Rotas FastAPI]
    C -->|mascarado + Fernet| D[(SQLite)]
    C --> E{Sinks protegidos}
    E -->|log / print / traceback| F[valor trocado pela máscara]
    E -->|HTTP sem login| G[403 TAINT_SINK_BLOCKED]
    E -->|erro na tela| H[mensagem sanitizada]
    F & G & H --> I[Evento de segurança]
    I -->|prompt sem PII| J[Gemini]
    J --> K[Dashboard com farol]
```

## Como rodar

Precisa de Python 3.10 ou mais novo.

```bash
python -m venv .venv
# Windows:  .venv\Scripts\activate
# Linux/Mac: source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env          # Windows: copy .env.example .env
# edite o .env e cole a chave do Gemini (grátis em https://aistudio.google.com/apikey)

python scripts/testar_gemini.py          # confere se a chave e o modelo funcionam
uvicorn app.main:app --reload
```

Abra **http://localhost:8000** para o dashboard e **http://localhost:8000/docs** para a documentação interativa da API (Swagger).

Sem chave, tudo funciona igual e o painel usa uma tradução local (aparece "modo offline"). Com chave, se o modelo principal (`gemini-3.5-flash`) responder 429 (limite do plano gratuito) ou 503 (alta demanda), o sistema usa o reserva (`gemini-3.5-flash-lite`) automaticamente.

## Roteiro de demonstração do dashboard

No painel, use o **Laboratório de testes** na ordem dos botões:

1. **Cadastrar morador de teste** → farol verde: os dados chegam e são guardados mascarados/criptografados.
2. **Enviar relato com telefone e saúde** → o texto livre é mascarado (`(11) *****-7766`, `[dado de saúde protegido]`).
3. **Ver cadastro sem login** → farol vermelho: a resposta tinha PII e foi bloqueada (`403 TAINT_SINK_BLOCKED`). A IA explica: "Tentaram acessar seu documento de saúde…".
4. **Entrar e ver o cadastro** → com login, o próprio morador vê os dados completos.
5. **Cadastro com CPF inválido** → o erro estoura sem mostrar o CPF (farol amarelo).
6. **Simular erros de desenvolvedor** → `logger.info(dados_de_saude)`, `print(senha)`, traceback com CPF e INSERT sem criptografia, todos bloqueados.

Ligue **Visão técnica (auditoria)** no topo para mostrar o evento técnico original ao lado da mensagem traduzida.

Para mexer no painel de bairros durante a demonstração: `python scripts/simular_esp32.py --sensor ESP32-GLIC-01`.

## Evidências (auditoria)

```bash
pytest -v                      # 32 testes: PII, taint, IA (Gemini simulado) e API
python scripts/auditoria.py    # com o servidor rodando: fluxo completo + varredura do banco e do log
python scripts/ver_banco.py    # mostra como os dados pessoais estão gravados (mascarado, cifrado, hash)
```

O `auditoria.py` cria um morador de teste, passa por todos os sinks e depois procura os dados crus dele no `dados/alagaalerta.db` e no `logs/alagaalerta.log`. O esperado é `NENHUM VAZAMENTO ENCONTRADO`.

## Endpoints principais

| Método | Rota | Para quê |
|---|---|---|
| POST | `/api/cidadaos` | Cadastro do morador (PII detectada, mascarada e criptografada) |
| POST | `/api/login` | Devolve o token de sessão |
| GET | `/api/cidadaos/{id}` | Dados completos: só com o token do próprio morador |
| POST | `/api/relatos` | Relato de alagamento (texto livre é escaneado) |
| GET | `/api/bairros` · `/api/alertas` · `/api/relatos` | Situação pública, sem PII |
| POST | `/api/sensores/{codigo}/leituras` | Leitura do ESP32 (`distancia_cm`) |
| GET | `/api/painel/resumo` · `/api/painel/eventos` | Farol e eventos traduzidos pela IA |
| POST | `/api/auditoria/vazamentos` | Reproduz erros comuns de desenvolvedor para provar os bloqueios |

## Regras do farol

| Farol | Quando |
|---|---|
| Verde | PII recebida e guardada com proteção (`PII_PROTEGIDA`) |
| Amarelo | Vazamento interno evitado: log, print, erro na tela ou gravação sem criptografia |
| Vermelho | Acesso não autenticado a dados pessoais bloqueado, ou vazamento evitado envolvendo saúde ou senha |

O farol do topo mostra o pior evento dos últimos 30 minutos.

## Decisões de segurança

- **CPF formatado** (`000.000.000-00`) sempre conta como PII, mesmo com dígito errado (pode ser um CPF real digitado errado). CPF só com números precisa ter dígito verificador válido, para não confundir com outros números.
- **Banco**: cada campo pessoal é guardado duas vezes, mascarado (para exibir) e criptografado com Fernet/AES (para o dono ver). O CPF também tem um HMAC para o login achar o cadastro sem guardar o CPF aberto. A senha só existe como hash PBKDF2.
- **Taint em duas camadas**: `TaintedStr` carrega a marca em concatenações e fatias; o registro de taint reconhece o valor mesmo quando ele perde a marca (por exemplo, dentro de um f-string).
- **IA como sink externo**: o prompt é montado só com metadados (código do evento, tipos de dado, módulo) e ainda passa pela camada de taint. A resposta da IA também é sanitizada.
- **Validação**: o erro 422 padrão do FastAPI devolve o valor digitado; aqui ele foi trocado por uma resposta sem o valor.

## Limitações conhecidas

- Nomes de pessoas dentro de texto livre não são detectados por regex (exigiria um modelo de NER).
- O registro de taint fica em memória; ao reiniciar, ele é recarregado a partir dos dados criptografados.
- As chaves de criptografia são geradas em `dados/segredos.json` só em desenvolvimento; em produção devem vir de um cofre de segredos.
