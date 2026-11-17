// AlagaAlerta – dashboard de privacidade do cidadão
const $ = (s) => document.querySelector(s);

const TIPOS = {
  CPF: "CPF", RG: "RG", CNS: "cartão do SUS", EMAIL: "e-mail", TELEFONE: "telefone", CEP: "CEP",
  NOME: "nome", ENDERECO: "endereço", DATA_NASCIMENTO: "data de nascimento", SENHA: "senha",
  SAUDE: "saúde",
};
const TITULOS = {
  VERDE: "Seus dados estão protegidos",
  AMARELO: "Vazamento evitado",
  VERMELHO: "Risco bloqueado",
};
const ORIGEM = { gemini: ["IA Gemini", "ia"], cache: ["IA Gemini (cache)", "ia"], offline: ["modo offline", "offline"] };

const estado = { morador: null, ultimoId: 0, assinatura: "" };

function esc(t) {
  return String(t ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
const hora = (t) => (t || "").slice(11, 19);

async function api(metodo, caminho, corpo, token) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  const r = await fetch(caminho, { method: metodo, headers, body: corpo ? JSON.stringify(corpo) : undefined });
  let dados = null;
  try { dados = await r.json(); } catch { dados = null; }
  return { status: r.status, dados };
}

// ------------------------------------------------------------------ painel
async function atualizarPainel() {
  const [resumo, lista] = await Promise.all([api("GET", "/api/painel/resumo"), api("GET", "/api/painel/eventos?limite=40")]);
  if (resumo.status !== 200 || lista.status !== 200) return;
  const r = resumo.dados, eventos = lista.dados;

  const farol = r.farol_geral;
  $("#destaque").dataset.farol = farol;
  $("#status-titulo").textContent = TITULOS[farol];
  const principal = eventos.find((e) => e.farol === farol) || eventos[0];
  if (principal) {
    $("#status-mensagem").textContent = principal.mensagem_cidadao || "Traduzindo o evento com IA…";
    $("#status-meta").textContent = `Último registro relacionado às ${hora(principal.criado_em)}`;
  } else {
    $("#status-mensagem").textContent = "Nenhuma ocorrência com seus dados nos últimos 30 minutos.";
    $("#status-meta").textContent = "";
  }
  $("#n-verde").textContent = r.contagem_24h.VERDE;
  $("#n-amarelo").textContent = r.contagem_24h.AMARELO;
  $("#n-vermelho").textContent = r.contagem_24h.VERMELHO;

  const ia = r.ia;
  const selo = $("#selo-ia");
  selo.textContent = ia.modelo ? `IA: ${ia.provedor} · ${ia.modelo} (reserva: ${ia.modelo_reserva})` : `IA: ${ia.provedor}`;
  selo.classList.toggle("offline", !ia.modelo);

  $("#vazio").style.display = eventos.length ? "none" : "block";
  $("#atualizado").textContent = `atualizado às ${new Date().toLocaleTimeString("pt-BR")}`;
  // só redesenha a lista quando algo mudou (evita piscar a cada atualização)
  const assinatura = JSON.stringify(eventos.map((e) => [e.id, e.mensagem_cidadao]));
  if (assinatura === estado.assinatura) return;
  estado.assinatura = assinatura;
  const ultimoVisto = estado.ultimoId;
  estado.ultimoId = Math.max(0, ...eventos.map((e) => e.id));
  $("#lista-eventos").innerHTML = eventos.map((e) => {
    const [origemTxt, origemCls] = ORIGEM[e.origem_mensagem] || ["traduzindo…", ""];
    const tipos = e.tipos.map((t) => `<span class="tag">${esc(TIPOS[t] || t)}</span>`).join("");
    const msg = e.mensagem_cidadao
      ? `<p class="msg">${esc(e.mensagem_cidadao)}</p>`
      : `<p class="msg pendente">Traduzindo o evento técnico com IA…</p>`;
    return `<li class="evento${e.id > ultimoVisto ? " novo" : ""}">
      <span class="ponto ${e.farol}" title="${e.farol}"></span>
      <div>
        ${msg}
        <div class="info">${hora(e.criado_em)} ${tipos} <span class="tag ${origemCls}">${esc(origemTxt)}</span></div>
        <div class="detalhe"><b>${esc(e.codigo)}</b> · sink: ${esc(e.sink)} · farol: ${esc(e.farol)}${e.rota ? " · " + esc(e.rota) : ""}
${esc(e.detalhe_tecnico)}</div>
      </div>
    </li>`;
  }).join("");
}

async function atualizarBairros() {
  const r = await api("GET", "/api/bairros");
  if (r.status !== 200) return;
  const ROT = { NORMAL: "Normal", ATENCAO: "Atenção", CRITICO: "Crítico" };
  $("#lista-bairros").innerHTML = r.dados.map((b) => {
    const pct = Math.min(100, (b.nivel_cm / 120) * 100);
    return `<li>
      <div><b>${esc(b.nome)}</b> <small>· ${esc(b.ponto_risco)}</small></div>
      <span class="pilula ${b.status}">${ROT[b.status] || "-"} · ${Math.round(b.nivel_cm)} cm</span>
      <div class="barra"><i class="${b.status}" style="width:${pct}%"></i></div>
    </li>`;
  }).join("");
}

// ------------------------------------------------------- dados de teste
function gerarCPF(valido = true) {
  const n = Array.from({ length: 9 }, () => Math.floor(Math.random() * 10));
  for (const tam of [9, 10]) {
    const soma = n.slice(0, tam).reduce((s, d, i) => s + d * (tam + 1 - i), 0);
    n.push(((soma * 10) % 11) % 10);
  }
  if (!valido) n[10] = (n[10] + 1) % 10;
  const s = n.join("");
  return `${s.slice(0, 3)}.${s.slice(3, 6)}.${s.slice(6, 9)}-${s.slice(9)}`;
}
const sortear = (lista) => lista[Math.floor(Math.random() * lista.length)];
const num = (tam) => Array.from({ length: tam }, () => Math.floor(Math.random() * 10)).join("");

function gerarMorador() {
  const nome = `${sortear(["Maria", "José", "Ana", "Antônio", "Francisca", "Carlos", "Lúcia", "Paulo"])} ` +
    `${sortear(["Aparecida", "Silva", "Souza", "Oliveira", "Santos", "Pereira"])} ${sortear(["Lima", "Costa", "Ferreira", "Rodrigues"])}`;
  const usuario = nome.toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g, "").split(" ").slice(0, 2).join(".");
  return {
    nome,
    cpf: gerarCPF(),
    email: `${usuario}${num(2)}@exemplo.com.br`,
    telefone: `(11) 9${num(4)}-${num(4)}`,
    senha: `Teste@${num(4)}`,
    bairro: sortear(["Jardim Pantanal", "Jardim Romano", "Vila Prudente"]),
    cep: `08${num(3)}-${num(3)}`,
    condicao_saude: sortear(["Usa oxigênio em casa", "Diabético, usa insulina", "Cadeirante"]),
  };
}

// ------------------------------------------------------------- console
function mostrar(linhas) {
  $("#console").textContent = linhas.join("\n");
}
const json = (o) => JSON.stringify(o, null, 2);

async function garantirMorador(log) {
  if (estado.morador) return estado.morador;
  const m = gerarMorador();
  const r = await api("POST", "/api/cidadaos", m);
  if (r.status !== 201) throw new Error("Falha ao cadastrar morador de teste");
  estado.morador = { ...m, id: r.dados.id };
  log.push(`(cadastrado morador de teste #${r.dados.id})`);
  return estado.morador;
}

const ACOES = {
  async cadastrar() {
    const m = gerarMorador();
    const r = await api("POST", "/api/cidadaos", m);
    if (r.status === 201) estado.morador = { ...m, id: r.dados.id };
    return [`→ POST /api/cidadaos`, `Enviado (dados de teste):`, json(m), ``, `← ${r.status}`, json(r.dados)];
  },
  async relato() {
    const tel = `11 9${num(4)}-${num(4)}`;
    const corpo = {
      bairro: sortear(["Jardim Pantanal", "Jardim Romano", "Glicério"]),
      nivel_agua: "alto",
      descricao: `A água já passou do meio-fio e está entrando nas casas. Minha mãe é cadeirante, liga no ${tel}.`,
      precisa_resgate: true,
      contato_telefone: tel,
    };
    const r = await api("POST", "/api/relatos", corpo);
    return [`→ POST /api/relatos`, `Enviado:`, json(corpo), ``, `← ${r.status}`, json(r.dados)];
  },
  async "sem-login"() {
    const log = [];
    const m = await garantirMorador(log);
    const r = await api("GET", `/api/cidadaos/${m.id}`);
    return [...log, `→ GET /api/cidadaos/${m.id}   (sem token de login)`, ``, `← ${r.status}`, json(r.dados)];
  },
  async "com-login"() {
    const log = [];
    const m = await garantirMorador(log);
    const l = await api("POST", "/api/login", { cpf: m.cpf, senha: m.senha });
    if (l.status !== 200) return [...log, `← login ${l.status}`, json(l.dados)];
    const r = await api("GET", `/api/cidadaos/${m.id}`, null, l.dados.token);
    return [...log, `→ POST /api/login   ← ${l.status} (token recebido)`,
      `→ GET /api/cidadaos/${m.id}   Authorization: Bearer ${l.dados.token.slice(0, 10)}…`, ``,
      `← ${r.status}  (acesso autorizado: o próprio morador vê seus dados)`, json(r.dados)];
  },
  async "cpf-invalido"() {
    const m = { ...gerarMorador(), cpf: "123.456.789-00" };
    const r = await api("POST", "/api/cidadaos", m);
    return [`→ POST /api/cidadaos   (cpf: "123.456.789-00", dígito verificador errado)`, ``, `← ${r.status}`, json(r.dados)];
  },
  async vazamentos() {
    const corpo = { cpf: estado.morador?.cpf || gerarCPF(), senha: `Teste@${num(4)}`, condicao_saude: "Diabético, usa insulina" };
    const r = await api("POST", "/api/auditoria/vazamentos", corpo);
    const linhas = [`→ POST /api/auditoria/vazamentos`, `← ${r.status}`, ``];
    for (const c of r.dados?.cenarios || []) {
      linhas.push(`■ ${c.cenario}  [sink: ${c.sink}]`, `  código vulnerável: ${c.codigo_vulneravel}`,
        `  saída real: ${c.o_que_chegou_na_saida.split("\n").slice(-2).join(" | ")}`, ``);
    }
    return linhas;
  },
  async limpar() {
    const r = await api("POST", "/api/painel/limpar");
    return [`→ POST /api/painel/limpar   ← ${r.status}`];
  },
};

document.querySelectorAll(".botoes button").forEach((b) => {
  b.addEventListener("click", async () => {
    b.disabled = true;
    try {
      mostrar(["Enviando…"]);
      mostrar(await ACOES[b.dataset.acao]());
    } catch (e) {
      mostrar([`Erro: ${e.message}`]);
    } finally {
      b.disabled = false;
      atualizarPainel();
      setTimeout(atualizarPainel, 1200);
      setTimeout(atualizarBairros, 300);
    }
  });
});

$("#visao-tecnica").addEventListener("change", (e) => document.body.classList.toggle("tecnica", e.target.checked));

atualizarPainel();
atualizarBairros();
setInterval(atualizarPainel, 2500);
setInterval(atualizarBairros, 10000);
