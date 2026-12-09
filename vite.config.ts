import { defineConfig, type Plugin } from 'vitest/config';

/**
 * CSP estricta. Solo se inyecta en el build: el servidor de desarrollo de Vite
 * necesita scripts y estilos en línea para la recarga en caliente.
 * - Sin red: el correo nunca sale del navegador (connect-src 'none').
 * - Sin imágenes remotas, sin formularios, sin <base> ni plugins.
 * - Trusted Types: el navegador bloquea cualquier uso de innerHTML y similares.
 */
export const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "object-src 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'",
].join('; ');

function cspPlugin(): Plugin {
  return {
    name: 'phishlens-csp',
    apply: 'build',
    transformIndexHtml: {
      order: 'post',
      handler: () => [
        { tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: CSP }, injectTo: 'head-prepend' },
        { tag: 'meta', attrs: { name: 'referrer', content: 'no-referrer' }, injectTo: 'head-prepend' },
      ],
    },
  };
}

export default defineConfig({
  // Se publica en zapermaster.github.io/PhishLens
  base: '/PhishLens/',
  plugins: [cspPlugin()],
  build: {
    // El polyfill de modulepreload no hace falta en navegadores actuales
    modulePreload: { polyfill: false },
    // Los .eml de ejemplo van siempre dentro del JS, nunca como data: URL ni fichero aparte
    assetsInlineLimit: 0,
  },
  test: {
    include: ['tests/**/*.test.ts'],
    environment: 'node',
  },
});
