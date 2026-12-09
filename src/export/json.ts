import type { Report } from '../analyzers';

/**
 * Informe en JSON. No incluye el cuerpo del correo ni el contenido de los
 * adjuntos: solo los resultados del análisis (y los hash de los adjuntos).
 */
export function reportToJson(report: Report): string {
  return JSON.stringify({ generator: 'PhishLens', ...report }, null, 2);
}
