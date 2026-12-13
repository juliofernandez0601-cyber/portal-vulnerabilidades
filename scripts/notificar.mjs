// Portal de vulnerabilidades — creado por Julys Fernandez
// Avisos por correo: crea "issues" en el repositorio de GitHub mencionando al dueño,
// y GitHub los envía por correo y a su app del celular.
//
//   node scripts/notificar.mjs informe    → vulnerabilidades explotadas nuevas + alertas nuevas del CSIRT-RD
//   node scripts/notificar.mjs servicios  → abre un aviso cuando un servicio cae y lo cierra cuando se resuelve
//
// Variables: GITHUB_TOKEN, GITHUB_REPOSITORY, OWNER (las pone GitHub Actions)
//            PORTAL_URL y PORTAL_USUARIO ("usuario:contraseña") solo para el modo servicios.
//            WHATSAPP_TELEFONO y WHATSAPP_APIKEY (opcionales): copia de cada aviso por WhatsApp con CallMeBot.

import { readFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';

const ZONA = 'America/Santo_Domingo';
const API = process.env.GITHUB_API_URL || 'https://api.github.com';
const REPO = process.env.GITHUB_REPOSITORY;
const TOKEN = process.env.GITHUB_TOKEN;
const OWNER = process.env.OWNER || (REPO || '').split('/')[0];
const MAX_AVISOS = 8; // máximo de avisos nuevos por ejecución, para no inundar el correo

const ETIQUETAS = {
  urgente: { color: 'e8452c', description: 'Vulnerabilidad explotada activamente (CISA KEV)' },
  'csirt-rd': { color: '002d62', description: 'Alerta del CSIRT-RD (República Dominicana)' },
  'caída': { color: 'f7e463', description: 'Caída o incidencia de un servicio vigilado' },
};

const hora = d => new Date(d || Date.now()).toLocaleString('es-DO', { timeZone: ZONA, dateStyle: 'medium', timeStyle: 'short' });
const marca = clave => `<!-- aviso:${clave} -->`;
const leerMarca = body => (String(body || '').match(/<!-- aviso:(.+?) -->/) || [])[1];
const linea = s => String(s || '').replace(/\s+/g, ' ').trim();
const enlaces = fuentes => (fuentes || []).filter(f => /^https:\/\//.test(f.url || '')).map(f => `[${linea(f.name)}](${f.url})`).join(' · ');

// ---------- WhatsApp (CallMeBot, opcional) ----------
const WA_TEL = (process.env.WHATSAPP_TELEFONO || '').replace(/[^\d+]/g, '');
const WA_KEY = (process.env.WHATSAPP_APIKEY || '').trim();
let waEnviados = 0;
async function whatsapp(texto) {
  if (!WA_TEL || !WA_KEY) return;
  if (waEnviados > 0) await new Promise(r => setTimeout(r, 5000)); // CallMeBot pide espaciar los mensajes
  waEnviados++;
  const url = `https://api.callmebot.com/whatsapp.php?phone=${encodeURIComponent(WA_TEL)}&apikey=${encodeURIComponent(WA_KEY)}&text=${encodeURIComponent(texto.slice(0, 900))}`;
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(20000) });
    const t = await r.text();
    if (!r.ok || /error|invalid|not allowed/i.test(t.slice(0, 500))) console.warn('WhatsApp no se pudo enviar:', r.status, t.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').slice(0, 160));
    else console.log('WhatsApp enviado.');
  } catch (e) { console.warn('WhatsApp no se pudo enviar:', e.message); }
}

async function gh(metodo, ruta, cuerpo) {
  const r = await fetch(API + ruta, {
    method: metodo,
    headers: { Authorization: `Bearer ${TOKEN}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'portal-vulnerabilidades' },
    body: cuerpo ? JSON.stringify(cuerpo) : undefined,
  });
  if (metodo === 'POST' && ruta.endsWith('/labels') && r.status === 422) return null; // la etiqueta ya existe
  if (!r.ok) throw new Error(`GitHub ${metodo} ${ruta}: ${r.status} ${await r.text()}`);
  return r.status === 204 ? null : r.json();
}

async function prepararEtiquetas() {
  for (const [name, e] of Object.entries(ETIQUETAS)) await gh('POST', `/repos/${REPO}/labels`, { name, ...e });
}

async function avisosExistentes(etiqueta, estado = 'all') {
  const mapa = new Map();
  for (let page = 1; page <= 5; page++) {
    const lista = await gh('GET', `/repos/${REPO}/issues?labels=${encodeURIComponent(etiqueta)}&state=${estado}&per_page=100&page=${page}`);
    for (const i of lista) { const c = leerMarca(i.body); if (c) mapa.set(c, i); }
    if (lista.length < 100) break;
  }
  return mapa;
}

async function crearAviso(titulo, cuerpo, etiqueta, clave, wa) {
  const body = `Aviso para @${OWNER}\n\n${cuerpo}\n\n---\nAviso automático del Portal de vulnerabilidades (creado por Julys Fernandez). ${marca(clave)}`;
  const i = await gh('POST', `/repos/${REPO}/issues`, { title: titulo.slice(0, 250), body, labels: [etiqueta] });
  console.log(`Aviso creado #${i.number}: ${titulo}`);
  if (wa) await whatsapp(`${wa}\n\nDetalles: ${i.html_url || ''}`.trim());
  return i;
}

// ---------- Modo informe: urgentes de CISA y alertas del CSIRT-RD ----------
async function informe() {
  const archivo = path.resolve('site/data/archivo.json');
  if (!existsSync(archivo)) return console.log('Todavía no hay informes.');
  const [ultimo] = JSON.parse(await readFile(archivo, 'utf8'));
  if (!ultimo) return console.log('Todavía no hay informes.');
  const inf = JSON.parse(await readFile(path.resolve('site/data/informes', `${ultimo.date}.json`), 'utf8'));
  const detalle = new Map(inf.sections.flatMap(s => s.items).map(i => [i.cve, i]));

  let creados = 0;
  const yaUrgentes = await avisosExistentes('urgente');
  for (const u of inf.urgent || []) {
    const clave = 'kev:' + u.cve;
    if (yaUrgentes.has(clave) || creados >= MAX_AVISOS) continue;
    const d = detalle.get(u.cve);
    const cuerpo = [
      `## 🔴 Vulnerabilidad explotada: ${u.cve}`,
      `**Producto:** ${linea(u.product)}`,
      d?.cvss ? `**Gravedad:** ${d.severity} (CVSS ${d.cvss})` : '',
      `**Qué pasa y qué hacer:** ${linea(u.note)}`,
      d?.solution && !linea(u.note).includes(linea(d.solution).slice(0, 40)) ? `**Solución:** ${linea(d.solution)}` : '',
      `**Fuentes oficiales:** ${enlaces(u.sources)}`,
      `\nInforme del ${ultimo.date}. Cierra este aviso cuando hayas aplicado la solución.`,
    ].filter(Boolean).join('\n\n');
    await crearAviso(`🔴 Urgente: ${u.cve} — ${linea(u.product)}`, cuerpo, 'urgente', clave,
      `🔴 *Urgente: vulnerabilidad explotada*\n*${u.cve}* — ${linea(u.product)}${d?.cvss ? ` (CVSS ${d.cvss})` : ''}\n${linea(u.note)}`);
    creados++;
  }

  const yaRD = await avisosExistentes('csirt-rd');
  for (const a of inf.rd?.alertas || []) {
    const clave = 'rd:' + a.url;
    if (!a.nueva || yaRD.has(clave) || creados >= MAX_AVISOS) continue;
    const cuerpo = [
      `## 🇩🇴 Nueva alerta del CSIRT-RD`,
      `**${linea(a.title)}**`,
      `**Fecha:** ${a.date}`,
      a.summary ? linea(a.summary) : '',
      a.cves?.length ? `**CVE mencionados:** ${a.cves.join(', ')}` : '',
      `**Leer la alerta oficial:** ${a.url}`,
    ].filter(Boolean).join('\n\n');
    await crearAviso(`🇩🇴 CSIRT-RD: ${linea(a.title)}`, cuerpo, 'csirt-rd', clave,
      `🇩🇴 *Nueva alerta del CSIRT-RD*\n${linea(a.title)}${a.cves?.length ? `\nCVE: ${a.cves.slice(0, 5).join(', ')}` : ''}\n${a.url}`);
    creados++;
  }
  console.log(`Avisos nuevos: ${creados}`);
}

// ---------- Modo servicios: caídas en vivo ----------
const ESTADO_TXT = { major: 'Caída o problema grave', minor: 'Incidencia' };
const claveIncidencia = (s, i) => `svc:${s.id}:${linea(i.title_en || i.title).toLowerCase().slice(0, 120)}`;

async function servicios() {
  const base = process.env.PORTAL_URL, cred = process.env.PORTAL_USUARIO;
  if (!base || !cred) return console.log('Faltan los secretos PORTAL_URL y PORTAL_USUARIO: no se revisan las caídas.');
  const r = await fetch(new URL('/api/estado', base), { headers: { Authorization: 'Basic ' + Buffer.from(cred).toString('base64') }, signal: AbortSignal.timeout(30000) });
  if (!r.ok) throw new Error(`El portal respondió ${r.status} (¿URL o usuario incorrectos?)`);
  const datos = await r.json();

  const activas = new Map();
  for (const s of datos.services || []) {
    if (s.state !== 'major' && s.state !== 'minor') continue;
    const lista = s.incidents?.length ? s.incidents : [{ title: 'El proveedor indica problemas en el servicio' }];
    for (const i of lista) activas.set(claveIncidencia(s, i), { s, i });
  }

  const abiertas = await avisosExistentes('caída', 'open');
  let creados = 0;
  for (const [clave, { s, i }] of activas) {
    if (abiertas.has(clave) || creados >= MAX_AVISOS) continue;
    const cuerpo = [
      `## ⚠️ ${linea(s.name)}: ${ESTADO_TXT[s.state]}`,
      `**Incidencia:** ${linea(i.title)}`,
      i.since ? `**Desde:** ${hora(i.since)}` : '',
      i.afecta ? `**Afecta a:** ${linea(i.afecta)}` : '',
      i.detail ? `**Última actualización del proveedor:** ${linea(i.detail)}` : '',
      `**Página oficial:** ${/^https:\/\//.test(i.url || '') ? i.url : s.page}`,
      `\nDetectado: ${hora(datos.checked_at)}. Este aviso se cerrará solo cuando el proveedor lo dé por resuelto.`,
    ].filter(Boolean).join('\n\n');
    await crearAviso(`⚠️ ${linea(s.name)}: ${linea(i.title)}`, cuerpo, 'caída', clave,
      `⚠️ *${linea(s.name)}: ${ESTADO_TXT[s.state]}*\n${linea(i.title)}${i.since ? `\nDesde: ${hora(i.since)}` : ''}`);
    creados++;
  }

  for (const [clave, issue] of abiertas) {
    if (!clave.startsWith('svc:') || activas.has(clave)) continue;
    await gh('POST', `/repos/${REPO}/issues/${issue.number}/comments`, { body: `✅ Resuelto: el proveedor ya no muestra esta incidencia como activa. Revisado: ${hora()}.` });
    await gh('PATCH', `/repos/${REPO}/issues/${issue.number}`, { state: 'closed', state_reason: 'completed' });
    console.log(`Aviso cerrado #${issue.number} (resuelto)`);
    await whatsapp(`✅ *Resuelto:* ${linea(issue.title).replace(/^⚠️\s*/, '')}`);
  }
  console.log(`Caídas activas: ${activas.size} · avisos nuevos: ${creados}`);
}

async function main() {
  if (!TOKEN || !REPO) throw new Error('Faltan GITHUB_TOKEN o GITHUB_REPOSITORY (este script se ejecuta en GitHub Actions).');
  await prepararEtiquetas();
  const modo = process.argv[2];
  if (modo === 'informe') await informe();
  else if (modo === 'servicios') await servicios();
  else throw new Error('Uso: node scripts/notificar.mjs informe|servicios');
}

main().catch(e => { console.error(e.message); process.exit(1); });
