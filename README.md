# PhishLens

<p>
  <a href="https://zapermaster.github.io/PhishLens/"><img alt="Web" src="https://img.shields.io/badge/Web-PhishLens-2f6bff?style=flat-square&logo=googlechrome&logoColor=white"></a>
  <a href="https://github.com/ZaperMaster/PhishLens/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/ZaperMaster/PhishLens/ci.yml?branch=main&style=flat-square&label=tests"></a>
  <a href="https://github.com/ZaperMaster/PhishLens/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://img.shields.io/github/actions/workflow/status/ZaperMaster/PhishLens/codeql.yml?branch=main&style=flat-square&label=CodeQL"></a>
  <img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-3178C6?style=flat-square&logo=typescript&logoColor=white">
  <img alt="Vite" src="https://img.shields.io/badge/Vite-646CFF?style=flat-square&logo=vite&logoColor=white">
  <img alt="Vitest" src="https://img.shields.io/badge/Vitest-6E9F18?style=flat-square&logo=vitest&logoColor=white">
  <img alt="Licencia MIT" src="https://img.shields.io/badge/licencia-MIT-green?style=flat-square">
</p>

Analizador de correos sospechosos que funciona **100 % en el navegador**. Arrastras un
archivo `.eml` (o pegas sus cabeceras) y PhishLens revisa la autenticación, el remitente,
el contenido, la ruta, los enlaces y los adjuntos para darte un **veredicto razonado**: 🟢 legítimo,
🟡 sospechoso o 🔴 probable phishing, con una puntuación de 0 a 100 y el porqué de cada punto.

> 🔒 **Tu correo nunca sale de tu equipo.** No hay servidor ni se sube nada; los enlaces y
> los adjuntos no se abren nunca y las imágenes remotas no se cargan.

**Pruébalo:** <https://zapermaster.github.io/PhishLens/> (trae 5 correos de ejemplo inventados).

<p align="center">
  <img src="docs/capturas/informe-claro.png" alt="Informe de PhishLens sobre un correo con dominio homógrafo: veredicto Probable phishing, riesgo 100/100 y los motivos" width="900">
</p>

| | |
|---|---|
| ![Informe en tema oscuro de una factura falsa con adjunto .pdf.exe](docs/capturas/informe-oscuro.png) | ![Informe en el móvil](docs/capturas/movil.png) |
| **Tema oscuro**: factura falsa enviada desde Gmail con un adjunto `.pdf.exe` | **Móvil**: el mismo informe adaptado a pantalla estrecha |
| ![Pantalla de inicio con la zona para arrastrar el correo y los ejemplos](docs/capturas/inicio.png) | |
| **Inicio**: arrastra el `.eml`, pega las cabeceras o prueba un ejemplo | |

## Qué analiza

| Bloque | Qué mira |
|---|---|
| **Autenticación** | Resultados de SPF, DKIM y DMARC de `Authentication-Results`, explicados en lenguaje llano, y si de verdad autentican **el dominio del remitente visible** (un SPF correcto de otro dominio no sirve de nada). |
| **Remitente** | From, Reply-To y Return-Path; nombres visibles engañosos («PayPal» desde otro dominio), dominios parecidos a marcas, **homógrafos** (letras cirílicas o griegas que parecen latinas, punycode), cuentas gratuitas que se hacen pasar por empresas, **TLD que no existen** (lista oficial de IANA), dominios y direcciones generados al azar remitentes que usan **tu propio nombre de usuario** y envíos masivos (con enlace de baja) desde cuentas gratuitas. |
| **Contenido y cabeceras** | Asuntos ofuscados con caracteres invisibles o letras «decorativas» (𝐏𝐫𝐞𝐦𝐢𝐨), textos que juran ser «de confianza», peticiones de contraseñas o datos, urgencia y amenazas, cebos de dinero, premios o casinos, direcciones de criptomonedas, saludos con tu nombre de usuario, marcas en el asunto, **texto oculto** de relleno, **fraude telefónico** (facturas falsas con un número «para cancelar»), **falsos avisos de entrega fallida** (`multipart/report` que no envía el servidor), marcas de filtros antispam, `Message-ID` roto, falsos «Re:» y estructura MIME rota. También **pretextos típicos** (buzón lleno, documento compartido, contraseña que caduca, mensaje de voz, paquete retenido, actividad sospechosa, nómina...), **fraude del CEO** (tarjetas regalo, cambio de cuenta bancaria), **timo nigeriano**, **extorsión** («te he grabado»), **quishing** (códigos QR), spam de IPTV o SEO y **texto ofuscado**: letras cirílicas mezcladas, *leetspeak* (c0ntraseña) y trozos ocultos en mitad de las palabras. Entiende español, inglés, portugués y francés. |
| **Ruta** | Línea temporal de los saltos `Received` (servidor, IP, protocolo y retraso entre saltos), con avisos de fechas incoherentes. |
| **Enlaces** | Análisis estático: texto que muestra un dominio y lleva a otro, IP en lugar de dominio, `@` en la URL, acortadores, TLD de riesgo, `http` sin cifrar, formularios e imágenes remotas; también las URLs de las **imágenes**, enlaces **ocultos**, alojamientos gratuitos donde cualquiera publica (`storage.googleapis.com`, Firebase, Netlify...), WhatsApp o Telegram URLs que llevan **tu dirección** para rastrearte o para rellenar una **página de acceso falsa**, dominios escritos **sin `http://`** («entra en banco-falso.com»), `<iframe>`, `<area>`, `<base>` y *meta refresh*, una marca escrita en la ruta (`web.net/www.banco.es/login`) y **formularios** de Google Forms, Microsoft Forms, Typeform... Desenvuelve las **redirecciones abiertas** (Google, AMP, Bing, YouTube, Facebook, LinkedIn, Safe Links...) y analiza también el destino final. **Nunca se abren.** |
| **Adjuntos** | Nombre, tipo, tamaño y **SHA-256**; extensiones peligrosas y doble extensión (`factura.pdf.exe`), macros de Office, tipo real según los *magic bytes* distinto del declarado contenido de los ZIP (sin descomprimir), **ZIP cifrados** o con la contraseña escrita en el correo, invitaciones de calendario (`.ics`) y **correos adjuntos** dentro del correo, que se analizan también. Por dentro: **HTML smuggling**, páginas falsas de inicio de sesión, redirecciones (también las escondidas en base64) y código ofuscado en adjuntos HTML/SVG, y JavaScript, acciones automáticas, ficheros incrustados y enlaces en los **PDF**. **Nunca se ejecutan.** |
| **Indicadores (IOC)** | Dominios, IP públicas, direcciones, URL y hashes listos para copiar a un SIEM o a una lista de bloqueo, con enlaces de consulta manual a VirusTotal, urlscan y AbuseIPDB (solo dominios, IP y hashes; nada se consulta si no pulsas). |

Cada señal suma puntos (por ejemplo, adjunto ejecutable +30, DMARC falla +25, enlace
engañoso +20). Con 30 o más el correo es **sospechoso** y con 60 o más, **probable phishing**.

El informe se puede **exportar** a JSON, a un HTML autónomo (sin scripts y con su propia CSP)
o imprimir / guardar como PDF.

## Cómo se usa

1. Abre la [web](https://zapermaster.github.io/PhishLens/).
2. Consigue el `.eml` del correo:
   - **Gmail**: abre el correo → ⋮ → *Descargar mensaje*.
   - **Outlook (web)**: ⋯ → *Guardar como* / *Descargar*.
   - **Thunderbird**: *Archivo* → *Guardar como* → *Archivo*.
   - También puedes copiar el *código fuente* / *mostrar original* y pegarlo en el cuadro de texto.
3. Arrástralo a la página (o haz clic para elegirlo). El veredicto aparece al momento.

### Ejecutarlo en local

Necesitas [Node.js](https://nodejs.org/) 22.12 o superior.

```powershell
git clone https://github.com/ZaperMaster/PhishLens.git
cd PhishLens
npm install
npm run dev
```

Abre la dirección que muestra Vite (normalmente <http://localhost:5173/PhishLens/>).
Para generar la versión de producción: `npm run build` (queda en `dist/`).

## Tests

```powershell
npm test            # 221 tests con Vitest
npm run typecheck   # comprobación de tipos de TypeScript
```

Hay tests del parser (MIME, codificaciones, cabeceras plegadas, `Received`), de cada
analizador, de la puntuación, de los 5 correos de ejemplo con su veredicto esperado, una **batería de 34 técnicas de evasión** que deben detectarse y 9 correos legítimos que no deben dar falsos positivos, de la
validación de entradas y de la exportación (incluido un correo hostil con `<script>`,
`onerror` y enlaces `javascript:` que debe acabar como texto). El workflow de
[CI](.github/workflows/ci.yml) los ejecuta en cada push junto con el build.

## Seguridad

El correo se trata como **contenido hostil**:

- Nada del correo se inserta con `innerHTML`: toda la interfaz se construye con
  `textContent`, y los enlaces se muestran como texto, nunca como `<a>`.
- **CSP estricta** en la web publicada: `default-src 'none'`, sin scripts en línea,
  `connect-src 'none'` (la página no puede enviar nada a ningún sitio) y **Trusted Types**
  (`require-trusted-types-for 'script'`), que hace que el navegador bloquee cualquier uso de
  `innerHTML` aunque se colara en el código.
- Límites de tamaño a la entrada (25 MB por archivo) y recortes en listas y textos largos.
- Sin dependencias en tiempo de ejecución: solo TypeScript, Vite y Vitest para desarrollar.
- En el repositorio: CodeQL, Dependabot, escaneo de secretos con *push protection* y
  `npm audit` en el CI.

## Comparación con otras herramientas

| | PhishLens | Analizadores de cabeceras web (MXToolbox, PowerDMARC...) | ThePhish / PEFA / eml_analyzer | Sublime Security |
|---|---|---|---|---|
| Sin servidor, el correo no sale de tu equipo | ✅ | ❌ | ⚠️ autoalojado | ❌ |
| SPF/DKIM/DMARC y ruta `Received` | ✅ | ✅ | ✅ | ✅ |
| Remitente, homógrafos y dominios parecidos | ✅ | ❌ | ⚠️ | ✅ |
| Enlaces engañosos y redirecciones abiertas | ✅ | ❌ | ⚠️ vía servicios externos | ✅ |
| Contenido de adjuntos HTML y PDF | ✅ estático | ❌ | ⚠️ vía sandbox externo | ✅ |
| Fraude telefónico y falsos rebotes | ✅ | ❌ | ❌ | ✅ |
| IOC para copiar | ✅ | ❌ | ✅ | ✅ |
| Reputación en VirusTotal/urlscan | 🔗 a mano | ❌ | ✅ automática | ✅ |
| Explicación en español sencillo | ✅ | ❌ | ❌ | ❌ |

## Estructura

```
src/
├── parser/      # lectura del .eml: cabeceras, MIME, codificaciones, Received
├── analyzers/   # auth, sender, content, route, links, attachments, iocs → informe
├── scoring/     # reglas, pesos y veredicto
├── data/        # marcas, proveedores gratuitos, acortadores, TLD de IANA...
├── export/      # JSON y HTML autónomo
├── ui/          # interfaz (sin innerHTML)
└── utils/       # dominios, homógrafos, HTML a texto e inspección de adjuntos HTML/PDF
samples/         # 5 correos de ejemplo con empresas y dominios ficticios
tests/           # tests de Vitest
```

## Limitaciones y mejoras futuras

PhishLens es una ayuda, no una garantía: ante la duda, contacta con la empresa por un canal
que ya conozcas. Lo que todavía no hace:

- **Verificar criptográficamente DKIM**: ahora se confía en el `Authentication-Results`
  que escribió tu servidor de correo. Verificarlo de verdad necesita consultar la clave
  pública en DNS, y la página no hace peticiones de red a propósito.
- **Detectar dominios registrados hace poco** (WHOIS/RDAP), que es una señal muy fiable de
  phishing, pero también requiere red.
- Consultar automáticamente listas de reputación (VirusTotal, URLhaus...): solo se ofrecen
  enlaces para buscarlo a mano, porque la página no envía tus datos a nadie.
- **Leer el contenido de los códigos QR**: se detecta el correo que te pide escanear uno para
  acceder a tu cuenta, pero no se lee la URL de la imagen (necesitaría una librería).
- Revisar la cadena **ARC** de los reenvíos y los flujos comprimidos de los PDF (solo se miran
  los objetos sin comprimir) y de los documentos de Office.
- Abrir archivos `.msg` de Outlook.

## Licencia

[MIT](LICENSE) © 2026 Alejandro Zapata
