/**
 * Tabla única de reglas. Cada hallazgo de un analizador apunta a una regla;
 * el peso de la regla es lo que suma a la puntuación de riesgo.
 *
 * - kind "risk": suma su peso (una sola vez por regla, aunque haya varios hallazgos).
 * - kind "info": contexto útil que no cambia la puntuación.
 * - kind "ok":   señal positiva (p. ej. SPF correcto).
 */
export type RuleKind = 'risk' | 'info' | 'ok';

export interface Rule {
  weight: number;
  kind: RuleKind;
  /** Motivo corto que se muestra en el veredicto. */
  label: string;
}

const risk = (weight: number, label: string): Rule => ({ weight, kind: 'risk', label });
const info = (label: string): Rule => ({ weight: 0, kind: 'info', label });
const ok = (label: string): Rule => ({ weight: 0, kind: 'ok', label });

export const RULES = {
  // Autenticación
  'auth.dmarc-fail': risk(25, 'DMARC falla: el dominio del remitente no autoriza este correo'),
  'auth.spf-fail': risk(15, 'SPF falla: el servidor de envío no está autorizado'),
  'auth.dkim-fail': risk(15, 'DKIM falla: la firma no es válida o el correo se ha modificado'),
  'auth.spf-softfail': risk(8, 'SPF dudoso (softfail)'),
  'auth.missing': risk(8, 'No hay resultados de autenticación (SPF/DKIM/DMARC)'),
  'auth.pass': ok('Autenticación correcta'),
  'auth.neutral': info('Resultado de autenticación neutro o con error temporal'),

  // Remitente y dominios
  'sender.display-spoof': risk(20, 'El nombre visible suplanta a otra empresa o dirección'),
  'domain.homograph': risk(25, 'Dominio homógrafo: usa letras de otro alfabeto que parecen latinas'),
  'domain.lookalike': risk(20, 'Dominio que imita a una marca conocida'),
  'sender.reply-mismatch': risk(10, 'Reply-To o Return-Path apuntan a otro dominio'),
  'sender.free-provider': risk(10, 'Correo gratuito que se presenta como empresa'),
  'domain.idn': info('Dominio internacionalizado (con caracteres no ASCII)'),
  'sender.missing-from': info('El correo no tiene remitente (From)'),

  // Ruta
  'route.none': info('No hay cabeceras Received'),
  'route.clock': info('Fechas incoherentes entre saltos'),
  'route.delay': info('Retraso grande entre saltos'),

  // Enlaces
  'links.text-mismatch': risk(20, 'El texto del enlace muestra un dominio distinto al real'),
  'links.obfuscated': risk(15, 'Enlace con IP, "@" o una codificación rara'),
  'links.shortener': risk(5, 'Enlace acortado que oculta el destino'),
  'links.risky-tld': risk(5, 'Enlace a un dominio con TLD de riesgo'),
  'links.http': info('Enlace sin cifrar (http)'),
  'links.form': info('El HTML contiene un formulario'),
  'links.remote-images': info('El HTML carga imágenes remotas (no se han cargado)'),

  // Adjuntos
  'attachments.dangerous': risk(30, 'Adjunto ejecutable o con doble extensión'),
  'attachments.macros': risk(20, 'Documento de Office con macros'),
  'attachments.type-mismatch': risk(10, 'El tipo del adjunto no coincide con su extensión'),
  'attachments.archive': info('Adjunto comprimido'),
} satisfies Record<string, Rule>;

export type RuleId = keyof typeof RULES;
