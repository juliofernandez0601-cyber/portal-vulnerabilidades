# Portal de vulnerabilidades

Creado por **Julys Fernandez**.

Sitio web privado que se actualiza solo cada mañana (6:57 a. m., hora de Santo Domingo) con las vulnerabilidades **críticas y altas** de **Windows, Linux, WordPress y otros productos conocidos** (Apple, Android, Chrome, Firefox, Cisco, Fortinet, Oracle, Adobe).

- **Datos oficiales:** catálogo de vulnerabilidades explotadas de **CISA (KEV)** y la base de datos **NVD del NIST**.
- **República Dominicana:** el portal muestra las alertas oficiales del **CSIRT-RD** y las noticias del **Centro Nacional de Ciberseguridad (CNCS)**, ambas tomadas de cncs.gob.do. También incluye las noticias de ciberseguridad de la última semana publicadas por medios dominicanos reconocidos (Diario Libre, Listín Diario, El Caribe, El Dinero, Acento, El Día, Hoy, N Digital, CDN, entre otros).
- **Verificación:** una vulnerabilidad solo aparece si además la confirma otra fuente oficial: el catálogo de CISA, el aviso del propio fabricante (Microsoft, Apple, Cisco, Wordfence, Patchstack, Ubuntu, Red Hat…) o una **alerta del CSIRT-RD**. Las que solo aparecen en NVD van a la sección **Sin confirmar**. Las noticias de prensa se muestran como referencia y no cuentan como confirmación.
- **Solución:** cada vulnerabilidad indica qué hacer: la versión a la que actualizar, el parche o la acción que exige CISA.
- **Acceso:** solo entran los correos que tú autorices. Cada persona recibe un código por correo para entrar.
- **Costo:** gratis con GitHub y Cloudflare (Cloudflare Access es gratis hasta 50 personas).

---

## Qué necesitas

1. Una cuenta de **GitHub**: https://github.com/signup
2. Una cuenta de **Cloudflare**: https://dash.cloudflare.com/sign-up

Tiempo aproximado: 20 a 30 minutos, una sola vez.

---

## Paso 1. Subir el proyecto a GitHub

1. En GitHub, pulsa **New repository** (o entra en https://github.com/new).
2. Nombre: `portal-vulnerabilidades`. Marca **Private**. Pulsa **Create repository**.
3. En la página del repositorio vacío, pulsa **uploading an existing file**.
4. Descomprime el archivo `portal-vulnerabilidades.zip` en tu computadora y **arrastra todo su contenido** a la página: las carpetas `scripts`, `site` y `.github`, y el archivo `README.md`. Pulsa **Commit changes**.

> **Si no ves la carpeta `.github`:** algunos sistemas ocultan las carpetas que empiezan con punto. En Mac pulsa `Cmd + Shift + .` en el Finder para verlas. En Windows, en el Explorador, activa **Vista → Mostrar → Elementos ocultos**. También puedes crearla a mano: en GitHub pulsa **Add file → Create new file**, escribe como nombre `.github/workflows/actualizar.yml` y pega dentro el contenido de ese archivo.

## Paso 2 (opcional, recomendado). Clave gratuita de NVD

Sin clave funciona igual, pero NVD limita la velocidad y a veces falla. Para pedir la clave:

1. Pídela en https://nvd.nist.gov/developers/request-an-api-key. Te llega por correo.
2. En tu repositorio de GitHub, entra en **Settings → Secrets and variables → Actions → New repository secret**.
3. En **Name** escribe `NVD_API_KEY` y en **Secret** pega la clave. Guarda.

## Paso 3. Generar el primer informe

1. En tu repositorio, abre la pestaña **Actions**. Si te lo pide, pulsa **I understand my workflows, go ahead and enable them**.
2. A la izquierda, elige **Actualizar informe diario** y pulsa **Run workflow** y luego **Run workflow**.
3. En 1 o 2 minutos aparecerá una marca verde ✓ y una carpeta nueva `site/data` en el repositorio.

Desde ese momento se ejecuta solo todos los días.

## Paso 4. Publicar el sitio con Cloudflare Pages

1. En https://dash.cloudflare.com entra en **Workers & Pages → Create → Pages → Connect to Git** (si te muestra la opción de Workers, busca la pestaña **Pages**).
2. Conecta tu cuenta de GitHub y elige el repositorio `portal-vulnerabilidades`.
3. Configuración:
   - **Project name:** el que quieras. Formará la dirección, por ejemplo `mi-vigia` da `https://mi-vigia.pages.dev`.
   - **Framework preset:** `None`
   - **Build command:** déjalo vacío
   - **Build output directory:** `site`
4. Pulsa **Save and Deploy**.

Cada vez que GitHub guarde el informe diario, Cloudflare publicará la nueva versión sola.

## Paso 5. Hacerlo privado: solo las personas que elijas

1. Entra en el panel **Zero Trust**: https://one.dash.cloudflare.com
   - La primera vez te pedirá un nombre de equipo y un plan: elige **Free**. Puede pedir una tarjeta, pero el plan Free no cobra hasta 50 usuarios.
2. Ve a **Access → Applications → Add an application → Self-hosted**.
3. Datos de la aplicación:
   - **Application name:** `Portal de vulnerabilidades`
   - **Domain:** `mi-vigia.pages.dev` (tu dirección, sin `https://`)
   - Añade un segundo dominio, `*.mi-vigia.pages.dev`, para proteger también las versiones de prueba.
4. **Policy (regla de acceso):**
   - **Policy name:** `Personas autorizadas`
   - **Action:** `Allow`
   - **Include → Emails:** escribe los correos de las personas que podrán entrar, uno por uno.
5. **Login methods:** deja **One-time PIN** activado. La persona escribe su correo, recibe un código y entra.
6. Guarda.

**Prueba:** abre tu dirección en una ventana de incógnito. Debe pedirte el correo. Si escribes uno que no está en la lista, no podrá entrar.

**Para añadir o quitar personas:** vuelve a **Access → Applications →** tu aplicación **→ Policies** y edita la lista de correos.

---

## Preguntas frecuentes

**¿Puedo cambiar la hora?** Sí. Edita `.github/workflows/actualizar.yml` y cambia la línea `cron: '57 10 * * *'`. La hora está en UTC, que son 4 horas más que en Santo Domingo. GitHub a veces retrasa la ejecución unos minutos.

**¿Puedo vigilar otros productos?** Sí. En `scripts/actualizar.mjs`, la lista `TECNOLOGIAS` define qué se vigila y `OFICIALES` define qué sitios cuentan como fuente oficial.

**¿Por qué algunas descripciones están en inglés?** La explicación y la solución en español se generan automáticamente a partir del tipo de fallo y de los datos oficiales. La descripción original de NVD se conserva tal cual, en inglés, para que puedas comprobarla.

**Un día salen pocas vulnerabilidades o ninguna.** Es normal. NVD tarda a veces en procesar los CVE nuevos, y el portal solo muestra lo que puede confirmar en una fuente oficial. Lo pendiente aparece en **Sin confirmar**.

**¿Qué medios dominicanos aparecen?** Solo los de la lista `PRENSA_OK` del script. Puedes añadir o quitar dominios ahí. Los artículos de otros sitios se descartan.

**El CSIRT-RD no publicó nada hoy.** Es normal: el CSIRT-RD publica alertas solo cuando hay algo relevante para el país. El portal siempre muestra sus alertas más recientes y marca como **Nueva** las de los últimos 7 días. Si un día no se puede leer cncs.gob.do, el portal lo indica en esa sección y el resto del informe se genera igual.

**¿Cuántos días guarda?** Los últimos 180. Puedes cambiarlo con `MAX_ARCHIVO` en el script.

**Antes de actuar en sistemas críticos**, revisa siempre el aviso oficial del fabricante, que está enlazado en cada vulnerabilidad.
