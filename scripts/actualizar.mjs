// Portal de vulnerabilidades — actualización diaria
// Descarga datos oficiales (CISA KEV + NVD), filtra tus tecnologías,
// verifica cada vulnerabilidad contra una segunda fuente oficial y guarda
// el informe del día en site/data/.
// Uso: node scripts/actualizar.mjs   (Node 20 o superior, sin dependencias)
// Variables opcionales: NVD_API_KEY (más rápido), HORAS (ventana, por defecto 24),
// KEV_FILE / NVD_FILE (archivos locales para pruebas).

import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';

const ZONA = 'America/Santo_Domingo';
const HORAS = Number(process.env.HORAS || 24);
const MAX_ITEMS = 40;          // máximo de vulnerabilidades por informe
const MAX_POR_TEC = 12;        // máximo por tecnología (el kernel de Linux publica muchas)
const MAX_ARCHIVO = 180;       // días que se conservan en el archivo
const DATA = path.resolve('site/data');

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const KEV_PAGE = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
const NVD_API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const nvdLink = id => `https://nvd.nist.gov/vuln/detail/${id}`;

// ---------- Tecnologías vigiladas ----------
const TECNOLOGIAS = [
  { tech: 'WordPress', test: t => /wordpress/i.test(t) },
  { tech: 'Windows', test: t => /cpe:2\.3:o:microsoft:windows|secure@microsoft\.com|\bwindows (server|10|11|kernel)\b/i.test(t) },
  { tech: 'Linux', test: t => /linux:linux_kernel|linux kernel|canonical:ubuntu|debian:debian_linux|redhat:|suse:|\bubuntu\b|red hat enterprise linux/i.test(t) },
  { tech: 'Otros', test: t => /cpe:2\.3:[aoh]:(apple|mozilla|cisco|fortinet|oracle|adobe):|google:(android|chrome)|product-security@apple\.com|security@mozilla\.org|psirt@cisco\.com|psirt@fortinet\.com|secalert_us@oracle\.com|psirt@adobe\.com|security@android\.com|chrome-cve-admin@google\.com/i.test(t) },
];
const VENDOR_KEV = /^(microsoft|linux|apple|google|mozilla|cisco|fortinet|oracle|adobe|wordpress|canonical|red ?hat|debian|suse)/i;

// Dominios oficiales de fabricantes y bases de datos reconocidas
const OFICIALES = [
  ['msrc.microsoft.com', 'Microsoft MSRC'], ['support.microsoft.com', 'Microsoft Support'],
  ['support.apple.com', 'Apple Security'], ['source.android.com', 'Android Security Bulletin'],
  ['chromereleases.googleblog.com', 'Chrome Releases'], ['mozilla.org', 'Mozilla Security'],
  ['cisco.com', 'Cisco Security Advisory'], ['fortiguard.com', 'Fortinet PSIRT'], ['fortiguard.fortinet.com', 'Fortinet PSIRT'],
  ['oracle.com', 'Oracle Security Alert'], ['helpx.adobe.com', 'Adobe Security Bulletin'],
  ['ubuntu.com', 'Ubuntu Security'], ['debian.org', 'Debian Security'], ['access.redhat.com', 'Red Hat Security'],
  ['bugzilla.redhat.com', 'Red Hat Bugzilla'], ['suse.com', 'SUSE Security'],
  ['git.kernel.org', 'Parche del kernel Linux'], ['lore.kernel.org', 'Lista oficial del kernel'],
  ['wordfence.com', 'Wordfence Intelligence'], ['patchstack.com', 'Patchstack'], ['wpscan.com', 'WPScan'],
  ['plugins.trac.wordpress.org', 'Cambio en el código del plugin (WordPress.org)'], ['wordpress.org', 'WordPress.org'],
];
const oficial = u => { try { const h = new URL(u).hostname.replace(/^www\./, ''); const m = OFICIALES.find(([d]) => h === d || h.endsWith('.' + d)); return m ? m[1] : null; } catch { return null; } };

// ---------- República Dominicana ----------
const CNCS_API = 'https://cncs.gob.do/wp-json/wp/v2/posts';
const CNCS_ALERTAS = 6;                // categoría "Alertas" del CNCS / CSIRT-RD
const CNCS_NOTICIAS = [10, 122, 123];  // "Noticias", "Actualidad", "Nota de prensa"
const PRENSA_RSS = 'https://news.google.com/rss/search?q=' + encodeURIComponent('(ciberseguridad OR ciberataque OR hackeo OR vulnerabilidad OR CNCS OR CSIRT) "República Dominicana" when:7d') + '&hl=es-419&gl=DO&ceid=DO:es-419';
// Solo medios dominicanos reconocidos y sitios del Gobierno
const PRENSA_OK = ['diariolibre.com', 'listindiario.com', 'elcaribe.com.do', 'eldinero.com.do', 'acento.com.do', 'eldia.com.do', 'hoy.com.do', 'n.com.do', 'cdn.com.do', 'elnuevodiario.com.do', 'elnacional.com.do', 'noticiassin.com', 'presidencia.gob.do', 'cncs.gob.do', 'indotel.gob.do', 'ogtic.gob.do'];

const ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', laquo: '«', raquo: '»', ndash: '–', mdash: '—', hellip: '…', rsquo: '’', lsquo: '‘', rdquo: '”', ldquo: '“', aacute: 'á', eacute: 'é', iacute: 'í', oacute: 'ó', uacute: 'ú', ntilde: 'ñ', Aacute: 'Á', Eacute: 'É', Iacute: 'Í', Oacute: 'Ó', Uacute: 'Ú', Ntilde: 'Ñ', uuml: 'ü', iquest: '¿', iexcl: '¡' };
const texto = h => String(h || '').replace(/<!\[CDATA\[|\]\]>/g, '').replace(/<[^>]*>/g, ' ')
  .replace(/&#x([0-9a-f]+);/gi, (_, x) => String.fromCodePoint(parseInt(x, 16))).replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n))
  .replace(/&([a-z]+);/gi, (m, e) => ENT[e] ?? m).replace(/\s+/g, ' ').trim();
const corto = (t, n = 260) => t.length > n ? t.slice(0, n).replace(/\s+\S*$/, '') + '…' : t;
const hostDe = u => { try { return new URL(u).hostname.replace(/^www\./, ''); } catch { return ''; } };

async function cargarRD(ahora) {
  const rd = { alertas: [], noticias: [], prensa: [], avisos: [] };
  const hace = dias => new Date(ahora - dias * 864e5).toISOString().slice(0, 10);
  // 1) Alertas oficiales del CSIRT-RD
  try {
    const j = process.env.CNCS_ALERTAS_FILE ? JSON.parse(await readFile(process.env.CNCS_ALERTAS_FILE, 'utf8'))
      : await getJSON(`${CNCS_API}?categories=${CNCS_ALERTAS}&per_page=12&_fields=id,date,link,title,excerpt,content`);
    rd.alertas = j.map(p => {
      const cuerpo = texto(p.content?.rendered);
      return { title: texto(p.title?.rendered), date: String(p.date).slice(0, 10), url: p.link,
        summary: corto(texto(p.excerpt?.rendered) || cuerpo), cves: [...new Set((cuerpo.match(/CVE-\d{4}-\d{4,7}/gi) || []).map(c => c.toUpperCase()))],
        nueva: String(p.date).slice(0, 10) >= hace(7) };
    }).filter(a => a.url?.startsWith('https://'));
  } catch (e) { rd.avisos.push('No se pudieron leer hoy las alertas del CSIRT-RD.'); console.warn('CNCS alertas:', e.message); }
  // 2) Noticias oficiales del CNCS
  try {
    const j = process.env.CNCS_NOTICIAS_FILE ? JSON.parse(await readFile(process.env.CNCS_NOTICIAS_FILE, 'utf8'))
      : await getJSON(`${CNCS_API}?categories=${CNCS_NOTICIAS.join(',')}&per_page=6&_fields=id,date,link,title,excerpt`);
    rd.noticias = j.map(p => ({ title: texto(p.title?.rendered), date: String(p.date).slice(0, 10), url: p.link, summary: corto(texto(p.excerpt?.rendered), 200) }))
      .filter(a => a.url?.startsWith('https://'));
  } catch (e) { rd.avisos.push('No se pudieron leer hoy las noticias del CNCS.'); console.warn('CNCS noticias:', e.message); }
  // 3) Prensa dominicana reconocida (últimos 7 días)
  try {
    const xml = process.env.PRENSA_FILE ? await readFile(process.env.PRENSA_FILE, 'utf8') : await getText(PRENSA_RSS);
    const vistos = new Set();
    for (const it of xml.split('<item>').slice(1)) {
      const tag = t => (it.match(new RegExp(`<${t}[^>]*>([\\s\\S]*?)</${t}>`)) || [])[1] || '';
      const srcUrl = (it.match(/<source url="([^"]+)"/) || [])[1] || '';
      const host = hostDe(srcUrl); if (!PRENSA_OK.some(d => host === d || host.endsWith('.' + d))) continue;
      const medio = texto(tag('source'));
      let title = texto(tag('title')); if (medio && title.endsWith(' - ' + medio)) title = title.slice(0, -(medio.length + 3));
      const url = texto(tag('link')); if (!url.startsWith('https://') || vistos.has(title)) continue;
      vistos.add(title);
      const d = new Date(texto(tag('pubDate')));
      rd.prensa.push({ title, url, source: medio || host, date: isNaN(d) ? '' : d.toISOString().slice(0, 10) });
    }
    rd.prensa.sort((a, b) => b.date.localeCompare(a.date)); rd.prensa = rd.prensa.slice(0, 8);
  } catch (e) { rd.avisos.push('No se pudo leer hoy la prensa dominicana.'); console.warn('Prensa:', e.message); }
  return rd;
}

// ---------- Explicaciones en español ----------
const CWE = {
  'CWE-79': 'inyectar código malicioso (XSS) que se ejecuta en el navegador de quien visita la página',
  'CWE-89': 'inyectar consultas SQL y leer o modificar la base de datos',
  'CWE-78': 'ejecutar comandos en el sistema operativo', 'CWE-77': 'ejecutar comandos en el sistema',
  'CWE-94': 'ejecutar código propio en el sistema', 'CWE-95': 'ejecutar código propio en el sistema',
  'CWE-787': 'corromper la memoria y potencialmente ejecutar código', 'CWE-119': 'corromper la memoria y potencialmente ejecutar código',
  'CWE-120': 'desbordar un búfer y potencialmente ejecutar código', 'CWE-122': 'desbordar la memoria y potencialmente ejecutar código',
  'CWE-416': 'usar memoria ya liberada y potencialmente ejecutar código', 'CWE-125': 'leer memoria a la que no debería tener acceso',
  'CWE-843': 'confundir tipos de datos en memoria y potencialmente ejecutar código',
  'CWE-22': 'leer o escribir archivos fuera de las carpetas permitidas', 'CWE-434': 'subir archivos peligrosos, como scripts, al servidor',
  'CWE-287': 'saltarse la autenticación', 'CWE-306': 'usar funciones críticas sin iniciar sesión', 'CWE-288': 'saltarse la autenticación',
  'CWE-862': 'hacer acciones para las que no tiene permiso', 'CWE-863': 'hacer acciones para las que no tiene permiso', 'CWE-285': 'hacer acciones para las que no tiene permiso',
  'CWE-269': 'obtener más privilegios de los que debería', 'CWE-250': 'obtener más privilegios de los que debería', 'CWE-266': 'obtener más privilegios de los que debería',
  'CWE-352': 'engañar a un usuario para que haga acciones sin saberlo (CSRF)', 'CWE-502': 'enviar datos manipulados que ejecutan código al procesarse',
  'CWE-918': 'hacer que el servidor envíe peticiones a otros sistemas (SSRF)', 'CWE-200': 'ver información confidencial',
  'CWE-400': 'dejar el servicio sin funcionar (denegación de servicio)', 'CWE-476': 'bloquear el programa (denegación de servicio)',
  'CWE-798': 'entrar usando credenciales incluidas en el propio software', 'CWE-601': 'redirigir a los usuarios a sitios maliciosos',
  'CWE-611': 'leer archivos internos mediante XML manipulado', 'CWE-190': 'provocar errores de cálculo que pueden corromper la memoria',
  'CWE-362': 'aprovechar una condición de carrera para ganar privilegios o corromper datos', 'CWE-20': 'enviar datos manipulados que el programa no valida bien',
};
const ACCION_KEV = [
  [/apply mitigations per vendor instructions/i, 'Aplica las correcciones según las instrucciones del fabricante; si no hay corrección disponible, deja de usar el producto. CISA lo considera prioritario.'],
  [/apply updates per vendor instructions/i, 'Aplica las actualizaciones según las instrucciones del fabricante. CISA lo considera prioritario.'],
];

function impacto(cve, m) {
  const cwes = (cve.weaknesses || []).flatMap(w => w.description.map(d => d.value));
  const que = cwes.map(c => CWE[c]).find(Boolean) || 'comprometer el producto afectado';
  const v = m?.vector || '';
  const como = [];
  if (/AV:N/.test(v)) como.push('a través de internet o la red');
  else if (/AV:L/.test(v)) como.push('con acceso local al equipo');
  if (/PR:N/.test(v)) como.push('sin necesidad de usuario ni contraseña');
  else if (/PR:L/.test(v)) como.push('con una cuenta de bajo nivel');
  if (/UI:R/.test(v)) como.push('si la víctima hace clic o abre algo');
  else if (/UI:N/.test(v)) como.push('sin que la víctima haga nada');
  return `Permite a un atacante ${que}${como.length ? ', ' + como.join(', ') : ''}.`;
}

function metrica(cve) {
  const M = cve.metrics || {};
  const all = [...(M.cvssMetricV31 || []), ...(M.cvssMetricV30 || []), ...(M.cvssMetricV40 || [])];
  if (!all.length) return null;
  const pick = all.find(x => x.type === 'Primary') || all[0];
  const d = pick.cvssData;
  const scores = [...new Set(all.map(x => x.cvssData.baseScore))];
  return { score: d.baseScore, sev: d.baseSeverity, vector: d.vectorString, discrepancia: scores.length > 1 ? scores : null };
}

function versiones(cve, desc) {
  const r = [];
  for (const c of cve.configurations || []) for (const n of c.nodes || []) for (const m of n.cpeMatch || []) {
    if (!m.vulnerable) continue;
    const p = m.criteria.split(':'); const prod = `${p[3]} ${p[4]}`.replace(/_/g, ' ');
    if (m.versionEndExcluding) r.push(`${prod} anteriores a ${m.versionEndExcluding}`);
    else if (m.versionEndIncluding) r.push(`${prod} hasta ${m.versionEndIncluding} incluida`);
    else if (p[5] && p[5] !== '*' && p[5] !== '-') r.push(`${prod} ${p[5]}`);
  }
  if (r.length) return [...new Set(r)].slice(0, 4).join('; ');
  const a = desc.match(/versions? up to,? and including,? ([\w.\-]+)/i); if (a) return `Hasta la ${a[1].replace(/[.,]$/, '')} incluida`;
  const b = desc.match(/(?:before|prior to) (?:version )?([\d][\w.\-]*)/i); if (b) return `Anteriores a la ${b[1].replace(/[.,]$/, '')}`;
  return 'no disponible';
}

function solucion(desc, kev, refs) {
  const parts = [];
  if (/^In the Linux kernel/i.test(desc) && !kev) return 'Instala la actualización de seguridad del kernel de tu distribución (Ubuntu, Debian, Red Hat, SUSE…) y reinicia el equipo. El parche oficial está enlazado abajo.';
  if (kev) { const k = ACCION_KEV.find(([re]) => re.test(kev.requiredAction)); parts.push(k ? k[1] : `Acción requerida por CISA: ${kev.requiredAction}`); if (kev.dueDate) parts.push(`Fecha límite de CISA para agencias de EE. UU.: ${kev.dueDate}.`); }
  const a = desc.match(/versions? up to,? and including,? ([\w.\-]+)/i);
  const b = desc.match(/(?:fixed in|patched in|upgrade to) (?:version )?([\d][\w.\-]*)/i) || desc.match(/(?:before|prior to) (?:version )?([\d][\w.\-]*)/i);
  if (b) parts.push(`Actualiza a la versión ${b[1].replace(/[.,]$/, '')} o posterior.`);
  else if (a) parts.push(`Actualiza a una versión posterior a la ${a[1].replace(/[.,]$/, '')}; si aún no existe, desactiva o elimina el componente mientras tanto.`);
  const patch = refs.find(r => (r.tags || []).includes('Patch') || /patch|update|advisory|bulletin|security/i.test(r.url));
  if (!parts.length || (!b && !a && !kev)) parts.push(patch ? 'Aplica la actualización o el parche indicado en el aviso oficial enlazado.' : 'Aplica la actualización del fabricante en cuanto esté disponible y revisa su aviso oficial.');
  return parts.join(' ');
}

function producto(cve, desc, kev) {
  if (kev) return `${kev.vendorProject} ${kev.product}`;
  if (/^In the Linux kernel/i.test(desc)) { const c = desc.match(/resolved:\s*([\w\/.\- ]{2,40}?):/); return 'Kernel de Linux' + (c ? ` (${c[1].trim()})` : ''); }
  const wp = desc.match(/The (.+?) (plugin|theme) for WordPress/i); if (wp) return `${wp[1]} (${wp[2] === 'theme' ? 'tema' : 'plugin'} de WordPress)`;
  for (const c of cve.configurations || []) for (const n of c.nodes || []) for (const m of n.cpeMatch || []) if (m.vulnerable) {
    const p = m.criteria.split(':'); return `${p[3]} ${p[4]}`.replace(/_/g, ' ').replace(/\b\w/g, x => x.toUpperCase());
  }
  const w = desc.match(/^(?:A|An|The)? ?(?:[\w-]+ )?vulnerability in ([A-Z][\w.\- ]{2,40}?)(?: could| allows| may|,| \()/); if (w) return w[1];
  return desc.split(/[.,]/)[0].slice(0, 70);
}

// ---------- Descarga ----------
const espera = ms => new Promise(r => setTimeout(r, ms));
async function getJSON(url, headers = {}) {
  for (let i = 1; i <= 4; i++) {
    try {
      const r = await fetch(url, { headers: { 'User-Agent': 'portal-vulnerabilidades/1.0', ...headers } });
      if (r.ok) return await r.json();
      console.warn(`Intento ${i}: ${r.status} en ${url}`);
    } catch (e) { console.warn(`Intento ${i}: ${e.message}`); }
    await espera(6000 * i);
  }
  throw new Error('No se pudo descargar ' + url);
}

async function getText(url) {
  for (let i = 1; i <= 3; i++) {
    try { const r = await fetch(url, { headers: { 'User-Agent': 'Mozilla/5.0 portal-vulnerabilidades/1.0' } }); if (r.ok) return await r.text(); console.warn(`Intento ${i}: ${r.status}`); }
    catch (e) { console.warn(`Intento ${i}: ${e.message}`); }
    await espera(4000 * i);
  }
  throw new Error('No se pudo descargar ' + url);
}

async function cargarKEV() {
  if (process.env.KEV_FILE) return JSON.parse(await readFile(process.env.KEV_FILE, 'utf8'));
  return getJSON(KEV_URL);
}

async function cargarNVD(desde, hasta) {
  if (process.env.NVD_FILE) return JSON.parse(await readFile(process.env.NVD_FILE, 'utf8')).vulnerabilities;
  const h = process.env.NVD_API_KEY ? { apiKey: process.env.NVD_API_KEY } : {};
  const iso = d => d.toISOString().replace('Z', '+00:00');
  const out = []; let start = 0, total = 1;
  while (start < total) {
    const u = `${NVD_API}?pubStartDate=${encodeURIComponent(iso(desde))}&pubEndDate=${encodeURIComponent(iso(hasta))}&resultsPerPage=2000&startIndex=${start}`;
    const j = await getJSON(u, h);
    out.push(...j.vulnerabilities); total = j.totalResults; start += j.resultsPerPage || 2000;
    if (start < total) await espera(process.env.NVD_API_KEY ? 1000 : 7000);
  }
  return out;
}

// ---------- Programa principal ----------
const hoyLocal = d => new Intl.DateTimeFormat('en-CA', { timeZone: ZONA, year: 'numeric', month: '2-digit', day: '2-digit' }).format(d);

async function main() {
  const ahora = new Date();
  const desde = new Date(ahora - HORAS * 3600e3);
  const fecha = hoyLocal(ahora);
  console.log(`Informe ${fecha}: CVE publicados desde ${desde.toISOString()}`);

  const kev = await cargarKEV();
  const kevMap = new Map(kev.vulnerabilities.map(v => [v.cveID, v]));
  const nvd = await cargarNVD(desde, ahora);
  console.log(`KEV: ${kev.vulnerabilities.length} entradas · NVD: ${nvd.length} CVE nuevos`);

  const rd = await cargarRD(ahora);
  const cncsPorCVE = new Map();
  for (const a of rd.alertas) for (const c of a.cves) if (!cncsPorCVE.has(c)) cncsPorCVE.set(c, a);
  console.log(`RD: ${rd.alertas.length} alertas CSIRT-RD · ${rd.noticias.length} noticias CNCS · ${rd.prensa.length} noticias de prensa`);

  const items = [], sinConfirmar = [];
  const nvdIds = new Set();
  for (const { cve } of nvd) {
    nvdIds.add(cve.id);
    if (cve.vulnStatus === 'Rejected') continue;
    const m = metrica(cve); const k = kevMap.get(cve.id);
    if (!k && (!m || m.score < 7)) continue;
    const desc = (cve.descriptions || []).find(d => d.lang === 'en')?.value || '';
    const cpes = JSON.stringify(cve.configurations || []);
    const texto = `${desc} ${cpes} ${cve.sourceIdentifier || ''}`;
    const t = TECNOLOGIAS.find(x => x.test(texto)); if (!t) continue;

    const refs = cve.references || [];
    const fuentes = [{ name: 'NVD (NIST)', url: nvdLink(cve.id) }];
    if (k) fuentes.push({ name: 'CISA KEV (explotada activamente)', url: KEV_PAGE });
    const alertaRD = cncsPorCVE.get(cve.id);
    if (alertaRD) fuentes.push({ name: 'CSIRT-RD (CNCS)', url: alertaRD.url });
    const vistos = new Set();
    for (const r of refs) { const n = oficial(r.url); if (n && !vistos.has(r.url) && fuentes.length < 5) { vistos.add(r.url); fuentes.push({ name: n, url: r.url }); } }

    const base = {
      cve: cve.id, product: producto(cve, desc, k), versions: versiones(cve, desc),
      severity: m ? (m.score >= 9 ? 'Crítica' : m.score >= 7 ? 'Alta' : 'Media') : 'no disponible',
      cvss: m?.score ?? null, exploited: !!k, tech: t.tech, rd: !!alertaRD,
      impact: impacto(cve, m) + (m?.discrepancia ? ` Las fuentes dan puntuaciones distintas: ${m.discrepancia.join(' / ')}.` : ''),
      solution: solucion(desc, k, refs), description_en: desc, published: cve.published, sources: fuentes,
    };
    if (fuentes.length >= 2) items.push(base);
    else sinConfirmar.push({ title: `${cve.id} · ${base.product}`, reason: 'Solo aparece en NVD; todavía no hay aviso del fabricante ni otra fuente oficial que lo confirme.', sources: fuentes });
  }

  items.sort((a, b) => (b.exploited - a.exploited) || ((b.cvss || 0) - (a.cvss || 0)));
  const cuenta = {};
  const top = items.filter(i => (cuenta[i.tech] = (cuenta[i.tech] || 0) + 1) <= MAX_POR_TEC || i.exploited).slice(0, MAX_ITEMS);

  // Urgente: añadidas a CISA KEV en los últimos 3 días (de tus tecnologías)
  const limite = hoyLocal(new Date(ahora - 3 * 864e5));
  const urgent = kev.vulnerabilities.filter(v => v.dateAdded >= limite && VENDOR_KEV.test(v.vendorProject)).map(v => ({
    cve: v.cveID, product: `${v.vendorProject} ${v.product}`,
    note: `Añadida al catálogo de CISA el ${v.dateAdded} porque ya se usa en ataques${v.knownRansomwareCampaignUse === 'Known' ? ', incluido ransomware' : ''}. ${(ACCION_KEV.find(([re]) => re.test(v.requiredAction)) || [, 'Sigue la acción requerida por CISA.'])[1]}`,
    sources: [{ name: 'CISA KEV', url: KEV_PAGE }, { name: 'NVD (NIST)', url: nvdLink(v.cveID) }, ...(cncsPorCVE.has(v.cveID) ? [{ name: 'CSIRT-RD (CNCS)', url: cncsPorCVE.get(v.cveID).url }] : [])],
  }));

  const sections = TECNOLOGIAS.map(({ tech }) => {
    const its = top.filter(i => i.tech === tech);
    return its.length ? { tech, items: its } : { tech, items: [], empty_note: 'No se publicó hoy ninguna vulnerabilidad crítica o alta confirmada para esta tecnología.' };
  });
  const orden = ['Windows', 'Linux', 'WordPress', 'Otros'];
  sections.sort((a, b) => orden.indexOf(a.tech) - orden.indexOf(b.tech));

  const crit = top.filter(i => i.cvss >= 9).length, exp = top.filter(i => i.exploited).length;
  const lider = top[0];
  const summary = top.length
    ? `Hoy se confirmaron ${top.length} ${top.length === 1 ? 'vulnerabilidad crítica o alta' : 'vulnerabilidades críticas o altas'} en tus tecnologías: ${crit} ${crit === 1 ? 'crítica' : 'críticas'} y ${top.length - crit} ${top.length - crit === 1 ? 'alta' : 'altas'}. ` +
      (exp ? `${exp} ${exp === 1 ? 'ya se está' : 'ya se están'} explotando según CISA. ` : 'Ninguna de las nuevas aparece todavía como explotada. ') +
      `La más importante es ${lider.cve} en ${lider.product} (CVSS ${lider.cvss ?? 'no disponible'}).` +
      (urgent.length ? ` Además, CISA añadió ${urgent.length} ${urgent.length === 1 ? 'vulnerabilidad explotada' : 'vulnerabilidades explotadas'} en los últimos días: revisa la sección urgente.` : '')
    : `Hoy no se publicó ninguna vulnerabilidad crítica o alta confirmada para tus tecnologías.` + (urgent.length ? ` Aun así, CISA añadió ${urgent.length} ${urgent.length === 1 ? 'vulnerabilidad explotada' : 'vulnerabilidades explotadas'} en los últimos días: revisa la sección urgente.` : '');

  const rdNuevas = rd.alertas.filter(a => a.nueva);
  const summaryFinal = summary + (rdNuevas.length ? ` En República Dominicana, el CSIRT-RD publicó ${rdNuevas.length} ${rdNuevas.length === 1 ? 'alerta' : 'alertas'} esta semana.` : '');
  const informe = {
    date: fecha, summary: summaryFinal, urgent, sections, rd, unconfirmed: sinConfirmar.slice(0, 25),
    sources_checked: [{ name: 'CISA Known Exploited Vulnerabilities', url: KEV_PAGE }, { name: 'NVD — National Vulnerability Database (NIST)', url: 'https://nvd.nist.gov/' }, { name: 'Avisos oficiales de cada fabricante (enlazados en cada vulnerabilidad)', url: 'https://nvd.nist.gov/general/nvd-dashboard' }, { name: 'CNCS / CSIRT-RD — alertas de República Dominicana', url: 'https://cncs.gob.do/category/alertas/' }, { name: 'Prensa dominicana reconocida (vía Google Noticias)', url: 'https://news.google.com/' }],
    stats: { nvd_revisados: nvd.length, confirmadas: items.length, mostradas: top.length },
    generated_at: ahora.toISOString(),
  };

  await mkdir(path.join(DATA, 'informes'), { recursive: true });
  await writeFile(path.join(DATA, 'informes', `${fecha}.json`), JSON.stringify(informe, null, 1));
  const archPath = path.join(DATA, 'archivo.json');
  let archivo = existsSync(archPath) ? JSON.parse(await readFile(archPath, 'utf8')) : [];
  archivo = [{ date: fecha, total: top.length, criticas: crit, explotadas: exp + urgent.length }, ...archivo.filter(a => a.date !== fecha)]
    .sort((a, b) => b.date.localeCompare(a.date)).slice(0, MAX_ARCHIVO);
  await writeFile(archPath, JSON.stringify(archivo, null, 1));
  console.log(`Listo: ${top.length} confirmadas, ${sinConfirmar.length} sin confirmar, ${urgent.length} urgentes.`);
}

main().catch(e => { console.error(e); process.exit(1); });
