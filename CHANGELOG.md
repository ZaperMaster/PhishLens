# Changelog

Todos los cambios relevantes de PhishLens se documentan aquí.
El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el proyecto usa [versionado semántico](https://semver.org/lang/es/).

## [1.3.0] - 2026-12-14

Menos falsos negativos: probé 34 técnicas reales para esquivar filtros y 22 pasaban por legítimas. Ahora todas dan al menos «sospechoso», y 9 correos legítimos de control siguen en verde.

### Añadido

- **Pretextos típicos** (+20): buzón lleno, documento compartido o para firmar, contraseña que caduca, mensaje de voz o fax, paquete retenido, verificación en dos pasos, actividad sospechosa, pago que no reconoces, factura pendiente y nómina. Solo cuentan si el correo trae un enlace o adjunto y no viene de la marca de verdad.
- **Combinaciones** (+15): petición de datos con urgencia o pretexto, y marca suplantada con pretexto.
- **Fraude del CEO** (+30), **timo nigeriano** (+25), **extorsión sin dirección de bitcoin** (+30), **quishing** con códigos QR (+25) y spam de IPTV, SEO o farmacia (+10).
- **Texto ofuscado**: letras cirílicas o griegas mezcladas con latinas, *leetspeak* (`c0ntraseña`) y texto oculto en mitad de las palabras. Además se buscan las palabras sin el texto oculto.
- Detección en **inglés, portugués y francés** de urgencia y peticiones de datos.
- **Enlaces**: dominios escritos sin `http://`, `<iframe>`, `<area>`, `<base>` y *meta refresh* (+15), otra web escrita en la ruta (+15), páginas de acceso con tu dirección ya escrita (+15) y formularios de Google Forms, Microsoft Forms, Typeform, Jotform... (+15).
- **Adjuntos**: ZIP cifrados o con la contraseña en el cuerpo (+30), redirecciones y direcciones escondidas en base64 dentro de adjuntos HTML, enlaces de las invitaciones `.ics` y **correos adjuntos** (`.eml`), que se analizan y suman sus señales.
- **Remitente**: envíos masivos con enlace de baja desde cuentas gratuitas (+15), nombres como «PayPaI» (con I mayúscula) y cargos como «Director» o «CEO» desde Gmail.
- Asuntos escritos todo en mayúsculas (+5).
- 48 tests nuevos (221 en total), entre ellos la batería de evasión.

## [1.2.0] - 2026-12-09

Mejoras tras comparar PhishLens con otros analizadores (MXToolbox, PowerDMARC, ThePhish, PEFA, eml_analyzer y las reglas de Sublime Security).

### Añadido

- **Indicadores (IOC)**: nuevo panel con dominios, IP públicas, direcciones, URL y SHA-256 para copiar de uno en uno o todos a la vez, con enlaces de consulta manual a VirusTotal, urlscan y AbuseIPDB (solo dominios, IP y hashes). También en el HTML exportado y en el JSON.
- **Redirecciones abiertas**: se desenvuelven las de Google (`/url` y AMP), Bing, YouTube, Facebook, LinkedIn y otras, y el destino final se analiza con todas las reglas (+10). Los Safe Links de Microsoft se desenvuelven sin penalizar.
- **Adjuntos HTML y SVG por dentro**: HTML smuggling (`atob`, `Blob`, `createObjectURL`, base64 enorme) (+30), código ofuscado, formularios de inicio de sesión falsos, redirecciones automáticas y tu dirección escrita dentro (+25).
- **PDF por dentro**: JavaScript, `/OpenAction`, `/Launch`, ficheros incrustados y XFA, aunque los nombres estén ofuscados con `#xx` (+20). Los enlaces del PDF se analizan como el resto.
- **Fraude telefónico («callback phishing»)**: facturas o suscripciones falsas con un teléfono para «cancelar» (+20).
- **Falsos avisos de entrega**: correos `multipart/report` o con asunto de rebote que no envía el servidor de correo (+15). Lo usaban 4 de 7 correos reales de spam probados.
- Más alojamientos gratuitos: IPFS (`w3s.link`, `nftstorage.link`, Pinata, Fleek, 4EVERLAND), CodePen y JSFiddle.
- 21 tests nuevos (173 en total).

## [1.1.0] - 2026-12-09

Detección mucho más amplia, ajustada con correos de spam y phishing reales que la versión 1.0.0 daba por legítimos.

### Añadido

- **Alineación con el remitente**: si SPF o DKIM pasan para otro dominio y no hay DMARC, se avisa de que nada autentica el `From` visible (+25).
- **Nuevo bloque «Contenido y cabeceras»** en la web y en el HTML exportado:
  - Asuntos o nombres ofuscados con caracteres invisibles o letras matemáticas «decorativas».
  - Frases de falsa seguridad («trusted sender», «este correo es seguro»), también en cabeceras `X-` inventadas.
  - Peticiones de contraseñas, códigos o datos bancarios (sin saltar con avisos del tipo «nunca te pediremos...»).
  - Urgencia y amenazas, cebos de dinero, premios y casinos, y direcciones de criptomonedas.
  - Saludos con el nombre de usuario de tu dirección y marcas en el asunto enviadas desde otro dominio.
  - Texto oculto de relleno y correos que solo son una imagen.
  - Cabeceras: marcas de filtros antispam, `Message-ID` ausente o roto, falsos «Re:»/«Fwd:», estructura MIME rota, sin fecha y destinatarios ocultos.
- **Remitente**: TLD inexistentes (lista oficial de IANA), dominios con etiquetas repetidas o letras al azar, direcciones con ristras de números y remitentes que se hacen llamar como tú.
- **Enlaces**: se analizan también las URLs de las imágenes, los enlaces ocultos con estilos, los alojamientos gratuitos (Google Cloud Storage, Firebase, Netlify, Vercel, imgur...), los enlaces a WhatsApp o Telegram y las URLs que llevan tu dirección de correo.
- 29 tests nuevos (152 en total) con correos inventados para cada regla.

### Corregido

- El aviso de «texto del enlace distinto al destino» no saltaba cuando el texto mostraba un dominio `.com`.
- Un texto de enlace con forma de dirección de correo que abre una web se explica como tal.
- Los avisos repetidos del mismo dominio se agrupan («(7 enlaces)») en lugar de repetirse.

## [1.0.0] - 2026-12-09

Primera versión pública.

### Añadido

- **Entrada del correo**: arrastrar y soltar un archivo `.eml` o pegar las cabeceras en bruto. Todo se analiza en el navegador y el correo nunca sale del equipo.
- **Veredicto**: semáforo 🟢/🟡/🔴 con una puntuación de 0 a 100 y la lista de motivos, cada uno con su peso.
- **Autenticación**: SPF, DKIM y DMARC explicados en lenguaje claro a partir de `Authentication-Results`.
- **Remitente**: detección de dominios parecidos (typosquatting), homógrafos y Punycode, discrepancias entre `From`, `Reply-To` y `Return-Path`, y cuentas de correo gratuito que se hacen pasar por empresas.
- **Ruta**: línea de tiempo de los saltos de las cabeceras `Received`, marcando los retrasos largos y las horas incoherentes entre servidores.
- **Enlaces**: análisis estático sin abrir nunca los enlaces (texto visible que no coincide con el destino, IP en la URL, acortadores, TLD de riesgo, dominios parecidos a marcas).
- **Adjuntos**: hash SHA-256, extensiones peligrosas y dobles, macros de Office y tipo MIME que no coincide con el contenido real. Los adjuntos nunca se ejecutan.
- **Exportación** del informe a JSON, a HTML autónomo (con su propia CSP y sin scripts) y a PDF mediante la impresión del navegador.
- **Interfaz** con tema claro y oscuro, diseño adaptado a móvil y cinco correos de ejemplo con marcas inventadas.
- **Seguridad**: el contenido del correo se trata como hostil; no se usa `innerHTML`, no se cargan imágenes remotas y se aplica una CSP estricta con Trusted Types.
- **Calidad**: 123 tests con Vitest, CI con GitHub Actions, CodeQL, Dependabot y despliegue automático en GitHub Pages.

[1.3.0]: https://github.com/ZaperMaster/PhishLens/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/ZaperMaster/PhishLens/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/ZaperMaster/PhishLens/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/ZaperMaster/PhishLens/releases/tag/v1.0.0
