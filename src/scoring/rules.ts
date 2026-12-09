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
  'auth.unaligned': risk(25, 'Ni SPF ni DKIM autentican el dominio del remitente visible'),
  'auth.pass': ok('Autenticación correcta'),
  'auth.neutral': info('Resultado de autenticación neutro o con error temporal'),

  // Remitente y dominios
  'sender.display-spoof': risk(20, 'El nombre visible suplanta a otra empresa o dirección'),
  'domain.homograph': risk(25, 'Dominio homógrafo: usa letras de otro alfabeto que parecen latinas'),
  'domain.lookalike': risk(20, 'Dominio que imita a una marca conocida'),
  'sender.reply-mismatch': risk(10, 'Reply-To o Return-Path apuntan a otro dominio'),
  'sender.free-provider': risk(10, 'Correo gratuito que se presenta como empresa'),
  'sender.random': risk(10, 'Dirección o dominio del remitente con aspecto aleatorio'),
  'domain.invalid-tld': risk(20, 'Dominio con una terminación (TLD) que no existe'),
  'sender.uses-your-name': risk(15, 'El remitente se hace llamar como tú'),
  'domain.idn': info('Dominio internacionalizado (con caracteres no ASCII)'),
  'sender.missing-from': info('El correo no tiene remitente (From)'),

  // Contenido y cabeceras
  'content.obfuscated-text': risk(15, 'Asunto o nombre con caracteres invisibles o letras «decorativas»'),
  'content.fake-trust': risk(15, 'El texto asegura que el correo es seguro o verificado'),
  'content.credentials': risk(15, 'Pide contraseñas, códigos o datos personales o bancarios'),
  'content.crypto': risk(15, 'Incluye una dirección de criptomonedas (típico de extorsiones)'),
  'content.urgency': risk(10, 'Mete prisa o amenaza con consecuencias'),
  'content.money-lure': risk(10, 'Promete premios, dinero, bonos o pagos'),
  'content.username-greeting': risk(10, 'Te llama por el nombre de usuario de tu dirección'),
  'content.callback': risk(20, 'Te pide que llames a un teléfono por un cargo o una suscripción (fraude telefónico)'),
  'content.brand-subject': risk(10, 'El asunto nombra una marca, pero el remitente no es de esa marca'),
  'content.hidden-text': risk(10, 'Texto escondido en el HTML para engañar a los filtros'),
  'content.image-only': info('Casi no tiene texto: el mensaje va en imágenes'),
  'headers.spam-flag': risk(15, 'Un servidor de correo ya lo marcó como spam'),
  'headers.message-id': risk(5, 'Message-ID ausente o añadido por el servidor que lo recibió'),
  'headers.fake-reply': risk(10, 'Finge ser una respuesta («Re:») sin serlo'),
  'headers.fake-bounce': risk(15, 'Se disfraza de aviso de entrega fallida sin serlo'),
  'headers.malformed': risk(5, 'Estructura MIME rota'),
  'headers.missing-date': info('El correo no tiene fecha (Date)'),
  'headers.undisclosed': info('Destinatarios ocultos o sin destinatario visible'),

  // Ruta
  'route.none': info('No hay cabeceras Received'),
  'route.clock': info('Fechas incoherentes entre saltos'),
  'route.delay': info('Retraso grande entre saltos'),

  // Enlaces
  'links.text-mismatch': risk(20, 'El texto del enlace muestra un dominio distinto al real'),
  'links.obfuscated': risk(15, 'Enlace con IP, "@" o una codificación rara'),
  'links.shortener': risk(5, 'Enlace acortado que oculta el destino'),
  'links.risky-tld': risk(5, 'Enlace a un dominio con TLD de riesgo'),
  'links.free-hosting': risk(10, 'Enlace a un alojamiento gratuito donde cualquiera puede publicar'),
  'links.hidden': risk(5, 'Enlaces ocultos en el HTML'),
  'links.open-redirect': risk(10, 'Usa la redirección de una web conocida para esconder el destino'),
  'links.off-channel': risk(5, 'Te lleva a hablar por WhatsApp o Telegram'),
  'links.personalized': info('Enlaces o imágenes que llevan tu dirección de correo (seguimiento)'),
  'links.http': info('Enlace sin cifrar (http)'),
  'links.form': info('El HTML contiene un formulario'),
  'links.remote-images': info('El HTML carga imágenes remotas (no se han cargado)'),

  // Adjuntos
  'attachments.dangerous': risk(30, 'Adjunto ejecutable o con doble extensión'),
  'attachments.macros': risk(20, 'Documento de Office con macros'),
  'attachments.html-smuggling': risk(30, 'Adjunto HTML que fabrica un fichero o esconde código al abrirlo'),
  'attachments.phish-page': risk(25, 'Adjunto que es una página falsa de inicio de sesión o redirige a otra web'),
  'attachments.pdf-active': risk(20, 'PDF con JavaScript, acciones automáticas o ficheros incrustados'),
  'attachments.type-mismatch': risk(10, 'El tipo del adjunto no coincide con su extensión'),
  'attachments.archive': info('Adjunto comprimido'),
} satisfies Record<string, Rule>;

export type RuleId = keyof typeof RULES;
