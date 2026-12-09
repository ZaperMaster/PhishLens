# Changelog

Todos los cambios relevantes de PhishLens se documentan aquí.
El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el proyecto usa [versionado semántico](https://semver.org/lang/es/).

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

[1.0.0]: https://github.com/ZaperMaster/PhishLens/releases/tag/v1.0.0
