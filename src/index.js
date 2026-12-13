// Portal de vulnerabilidades — creado por Julys Fernandez
// 1) Protege todo el sitio con usuario y contraseña.
//    Los usuarios se guardan en Cloudflare como secreto llamado USUARIOS:
//      usuario1:contraseña1,usuario2:contraseña2
// 2) /api/estado consulta en vivo las páginas oficiales de estado de los servicios
//    más usados por las empresas (resultado guardado 2 minutos en caché).

const REALM = 'Portal de vulnerabilidades';

// ---------- Servicios vigilados ----------
// tipo: statuspage | google | aws | azure | slack | enlace
const SERVICIOS = [
  { id: 'm365', name: 'Microsoft 365 (Outlook, Teams, OneDrive)', group: 'Microsoft', tipo: 'enlace', page: 'https://status.cloud.microsoft/',
    note: 'Microsoft no publica el estado general en formato abierto. Para ver incidencias de tu empresa: Centro de administración de Microsoft 365 → Estado → Estado del servicio.' },
  { id: 'azure', name: 'Microsoft Azure', group: 'Microsoft', tipo: 'azure', url: 'https://azure.status.microsoft/en-us/status/feed/', page: 'https://azure.status.microsoft/es-es/status' },
  { id: 'gws', name: 'Google Workspace (Gmail, Drive, Meet)', group: 'Google', tipo: 'google', url: 'https://www.google.com/appsstatus/dashboard/incidents.json', page: 'https://www.google.com/appsstatus/dashboard/' },
  { id: 'gcp', name: 'Google Cloud', group: 'Google', tipo: 'google', url: 'https://status.cloud.google.com/incidents.json', page: 'https://status.cloud.google.com/' },
  { id: 'aws', name: 'Amazon Web Services (AWS)', group: 'Nube', tipo: 'aws', url: 'https://health.aws.amazon.com/public/currentevents', page: 'https://health.aws.amazon.com/health/status' },
  { id: 'cloudflare', name: 'Cloudflare', group: 'Nube', tipo: 'statuspage', url: 'https://www.cloudflarestatus.com/api/v2/summary.json', page: 'https://www.cloudflarestatus.com/' },
  { id: 'zoom', name: 'Zoom', group: 'Comunicación', tipo: 'statuspage', url: 'https://status.zoom.us/api/v2/summary.json', page: 'https://status.zoom.us/' },
  { id: 'slack', name: 'Slack', group: 'Comunicación', tipo: 'slack', url: 'https://slack-status.com/api/v2.0.0/current', page: 'https://slack-status.com/' },
  { id: 'whatsapp', name: 'WhatsApp / Meta', group: 'Comunicación', tipo: 'enlace', page: 'https://metastatus.com/', note: 'Meta no publica su estado en formato abierto: abre su página oficial para comprobarlo.' },
  { id: 'dropbox', name: 'Dropbox', group: 'Archivos y trabajo', tipo: 'statuspage', url: 'https://status.dropbox.com/api/v2/summary.json', page: 'https://status.dropbox.com/' },
  { id: 'jira', name: 'Atlassian Jira', group: 'Archivos y trabajo', tipo: 'statuspage', url: 'https://jira-software.status.atlassian.com/api/v2/summary.json', page: 'https://jira-software.status.atlassian.com/' },
  { id: 'github', name: 'GitHub', group: 'Archivos y trabajo', tipo: 'statuspage', url: 'https://www.githubstatus.com/api/v2/summary.json', page: 'https://www.githubstatus.com/' },
];

const ORDEN = { major: 0, minor: 1, maint: 2, unknown: 3, link: 4, ok: 5 };
const limpio = s => String(s || '').replace(/<!\[CDATA\[|\]\]>/g, '').replace(/<[^>]*>/g, ' ')
  .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&nbsp;/g, ' ')
  .replace(/\s+/g, ' ').trim();
const corto = (t, n = 280) => { t = limpio(t); return t.length > n ? t.slice(0, n).replace(/\s+\S*$/, '') + '…' : t; };
const https = u => (/^https:\/\//.test(u || '') ? u : '');

async function traer(url, como = 'json') {
  const r = await fetch(url, { headers: { 'User-Agent': 'portal-vulnerabilidades/1.0 (estado de servicios)', Accept: como === 'json' ? 'application/json' : '*/*' }, signal: AbortSignal.timeout(8000), cf: { cacheTtl: 60 } });
  if (!r.ok) throw new Error('HTTP ' + r.status);
  const buf = new Uint8Array(await r.arrayBuffer());
  // AWS a veces responde en UTF-16 con BOM
  let txt = buf[0] === 0xff && buf[1] === 0xfe ? new TextDecoder('utf-16le').decode(buf.subarray(2))
    : buf[0] === 0xfe && buf[1] === 0xff ? new TextDecoder('utf-16be').decode(buf.subarray(2))
    : new TextDecoder().decode(buf);
  txt = txt.replace(/^﻿/, '');
  return como === 'json' ? JSON.parse(txt) : txt;
}

// ---------- Lectores por formato ----------
const LECTORES = {
  async statuspage(s) {
    const j = await traer(s.url);
    const ind = j.status?.indicator || 'none';
    const inc = (j.incidents || []).filter(i => i.status !== 'resolved' && i.status !== 'postmortem').map(i => ({
      title: i.name, status: i.status, since: i.created_at, url: https(i.shortlink) || s.page,
      detail: corto(i.incident_updates?.[0]?.body), afecta: (i.components || []).map(c => c.name).slice(0, 6).join(', '),
    }));
    const mant = (j.scheduled_maintenances || []).filter(m => m.status === 'in_progress').map(m => ({
      title: m.name, status: 'mantenimiento', since: m.started_at || m.scheduled_for, url: https(m.shortlink) || s.page, detail: corto(m.incident_updates?.[0]?.body),
    }));
    const state = ind === 'major' || ind === 'critical' ? 'major' : ind === 'minor' ? 'minor' : ind === 'maintenance' || mant.length ? 'maint' : inc.length ? 'minor' : 'ok';
    return { state, incidents: [...inc, ...mant] };
  },
  async google(s) {
    const j = await traer(s.url);
    const activos = (Array.isArray(j) ? j : []).filter(i => !i.end);
    const inc = activos.map(i => ({
      title: (i.service_name ? i.service_name + ': ' : '') + corto(String(i.external_desc || '').split('\n')[0], 160),
      status: i.status_impact === 'SERVICE_OUTAGE' ? 'caída' : i.status_impact === 'SERVICE_DISRUPTION' ? 'interrupción' : 'información',
      since: i.begin, url: i.uri ? new URL(i.uri, s.page).href : s.page, detail: corto(i.most_recent_update?.text),
      afecta: (i.affected_products || []).map(p => p.title).slice(0, 6).join(', '),
      grave: i.status_impact === 'SERVICE_OUTAGE' || i.severity === 'high',
    }));
    const state = inc.some(i => i.grave) ? 'major' : inc.some(i => i.status !== 'información') ? 'minor' : inc.length ? 'minor' : 'ok';
    return { state, incidents: inc };
  },
  async aws(s) {
    const j = await traer(s.url);
    const ev = (Array.isArray(j) ? j : []).filter(e => String(e.status) !== '0');
    const inc = ev.map(e => {
      const log = (e.event_log || []).slice(-1)[0] || {};
      const fecha = Number(e.date) ? new Date(Number(e.date) * 1000).toISOString() : e.date;
      return { title: `${e.service_name || e.service || 'AWS'}${e.region_name ? ' (' + e.region_name + ')' : ''}: ${limpio(e.summary)}`,
        status: String(e.status) === '3' ? 'interrupción' : String(e.status) === '2' ? 'degradado' : 'información',
        since: fecha, url: s.page, detail: corto(log.message), grave: String(e.status) === '3' };
    });
    const state = inc.some(i => i.grave) ? 'major' : inc.some(i => i.status === 'degradado') ? 'minor' : inc.length ? 'minor' : 'ok';
    return { state, incidents: inc };
  },
  async azure(s) {
    const xml = await traer(s.url, 'text');
    const items = xml.split(/<item[\s>]/).slice(1).map(it => {
      const tag = t => (it.match(new RegExp(`<${t}[^>]*>([\\s\\S]*?)</${t}>`)) || [])[1] || '';
      const d = new Date(limpio(tag('pubDate')));
      return { title: limpio(tag('title')), status: 'activo', since: isNaN(d) ? '' : d.toISOString(), url: https(limpio(tag('link'))) || s.page, detail: corto(tag('description')) };
    });
    return { state: items.length ? 'major' : 'ok', incidents: items };
  },
  async slack(s) {
    const j = await traer(s.url);
    const inc = (j.active_incidents || []).map(i => ({
      title: i.title, status: i.type === 'outage' ? 'caída' : i.type === 'maintenance' ? 'mantenimiento' : 'incidencia', since: i.date_created,
      url: https(i.url) || s.page, detail: corto(i.notes?.[0]?.body), afecta: (i.services || []).slice(0, 6).join(', '),
    }));
    const state = !inc.length ? 'ok' : inc.some(i => i.status === 'caída') ? 'major' : inc.every(i => i.status === 'mantenimiento') ? 'maint' : 'minor';
    return { state, incidents: inc };
  },
};

async function consultarEstado() {
  const resultados = await Promise.all(SERVICIOS.map(async s => {
    const base = { id: s.id, name: s.name, group: s.group, page: s.page, note: s.note || '' };
    if (s.tipo === 'enlace') return { ...base, state: 'link', incidents: [] };
    try { return { ...base, ...(await LECTORES[s.tipo](s)) }; }
    catch (e) { return { ...base, state: 'unknown', incidents: [], note: 'No se pudo consultar su página oficial en este momento.' }; }
  }));
  resultados.sort((a, b) => ORDEN[a.state] - ORDEN[b.state]);
  return { checked_at: new Date().toISOString(), services: resultados };
}

async function estado(request, ctx) {
  const cache = caches.default;
  const clave = new Request(new URL('/__cache/estado-v1', request.url).href);
  const guardado = await cache.match(clave);
  if (guardado) return respuestaPrivada(guardado);
  const datos = await consultarEstado();
  const resp = new Response(JSON.stringify(datos), { headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'public, max-age=120' } });
  ctx.waitUntil(cache.put(clave, resp.clone()));
  return respuestaPrivada(resp);
}
function respuestaPrivada(resp) {
  const r = new Response(resp.body, resp);
  r.headers.set('Cache-Control', 'private, no-store');
  return r;
}

// ---------- Acceso con usuario y contraseña ----------
function leerUsuarios(valor) {
  const mapa = new Map();
  for (const par of String(valor || '').split(',')) {
    const i = par.indexOf(':');
    if (i > 0) mapa.set(par.slice(0, i).trim(), par.slice(i + 1).trim());
  }
  return mapa;
}

async function iguales(a, b) {
  const enc = new TextEncoder();
  const [x, y] = await Promise.all([crypto.subtle.digest('SHA-256', enc.encode(a)), crypto.subtle.digest('SHA-256', enc.encode(b))]);
  const ax = new Uint8Array(x), ay = new Uint8Array(y);
  let d = 0;
  for (let i = 0; i < ax.length; i++) d |= ax[i] ^ ay[i];
  return d === 0;
}

function pedirClave() {
  return new Response('Acceso restringido. Escribe tu usuario y contraseña.', {
    status: 401,
    headers: { 'WWW-Authenticate': `Basic realm="${REALM}", charset="UTF-8"`, 'Cache-Control': 'no-store', 'Content-Type': 'text/plain; charset=utf-8' },
  });
}

async function autorizado(request, usuarios) {
  const auth = request.headers.get('Authorization') || '';
  if (!auth.startsWith('Basic ')) return false;
  try {
    const bytes = Uint8Array.from(atob(auth.slice(6)), c => c.charCodeAt(0));
    const texto = new TextDecoder().decode(bytes);
    const i = texto.indexOf(':');
    const usuario = texto.slice(0, i), clave = texto.slice(i + 1);
    return i > 0 && usuarios.has(usuario) && await iguales(usuarios.get(usuario), clave);
  } catch { return false; }
}

export default {
  async fetch(request, env, ctx) {
    const usuarios = leerUsuarios(env.USUARIOS);
    if (!usuarios.size) {
      return new Response('El portal está cerrado: falta configurar el secreto USUARIOS en Cloudflare.', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    }
    if (!(await autorizado(request, usuarios))) return pedirClave();

    const url = new URL(request.url);
    if (url.pathname === '/api/estado') {
      try { return await estado(request, ctx); }
      catch { return new Response(JSON.stringify({ error: 'No se pudo consultar el estado de los servicios.' }), { status: 502, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } }); }
    }
    const resp = await env.ASSETS.fetch(request);
    return respuestaPrivada(resp);
  },
};
