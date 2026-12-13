// Portal de vulnerabilidades — creado por Julys Fernandez
// Protege todo el sitio con usuario y contraseña.
// Los usuarios se guardan en Cloudflare como secreto llamado USUARIOS, con este formato:
//   usuario1:contraseña1,usuario2:contraseña2

const REALM = 'Portal de vulnerabilidades';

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

export default {
  async fetch(request, env) {
    const usuarios = leerUsuarios(env.USUARIOS);
    if (!usuarios.size) {
      return new Response('El portal está cerrado: falta configurar el secreto USUARIOS en Cloudflare.', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    }
    const auth = request.headers.get('Authorization') || '';
    if (auth.startsWith('Basic ')) {
      try {
        const bytes = Uint8Array.from(atob(auth.slice(6)), c => c.charCodeAt(0));
        const texto = new TextDecoder().decode(bytes);
        const i = texto.indexOf(':');
        const usuario = texto.slice(0, i), clave = texto.slice(i + 1);
        if (i > 0 && usuarios.has(usuario) && await iguales(usuarios.get(usuario), clave)) {
          const resp = await env.ASSETS.fetch(request);
          const r = new Response(resp.body, resp);
          r.headers.set('Cache-Control', 'private, no-store');
          return r;
        }
      } catch { /* encabezado inválido: se vuelve a pedir la clave */ }
    }
    return pedirClave();
  },
};
