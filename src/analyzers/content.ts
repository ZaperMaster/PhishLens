import { firstAddress } from '../parser/address';
import { getHeader } from '../parser/headers';
import type { ParsedEmail } from '../parser/types';
import { brandsMentioned, registrableDomain, toUnicodeHost } from '../utils/domains';
import { hiddenText, htmlToText, INVISIBLE_CHARS } from '../utils/html';
import { defineAnalyzer, type Finding } from './types';

export interface KeywordGroup {
  category: string;
  words: string[];
}

export interface ContentData {
  /** Asunto sin caracteres invisibles y con las letras «decorativas» pasadas a normales. */
  cleanSubject: string;
  /** Caracteres invisibles en el asunto y el nombre del remitente. */
  invisibleChars: number;
  /** Letras o números «matemáticos» (𝐏𝐚𝐲𝐦𝐞𝐧𝐭, 𝟰𝟲...) en el asunto y el nombre. */
  decorativeChars: number;
  /** Longitud del texto escondido con estilos en el HTML. */
  hiddenTextChars: number;
  /** Expresiones sospechosas encontradas, por categoría. */
  keywords: KeywordGroup[];
  /** Cabeceras de filtros antispam que lo marcan como spam. */
  spamHeaders: string[];
}

/** Máximo de texto que se revisa (los correos enormes se recortan). */
const MAX_TEXT = 200_000;

/** Selector de variación U+FE0F/FE0E: invisible salvo justo detrás de un emoji. */
const VARIATION_SELECTOR = /[\ufe00-\ufe0f]/u;
const PICTOGRAPHIC = /[\p{Extended_Pictographic}\u20e3]/u;

/** Cuenta los caracteres invisibles de un texto (incluidos selectores de variación sueltos). */
export function countInvisible(text: string): number {
  let count = (text.match(INVISIBLE_CHARS) ?? []).length;
  let prev = '';
  for (const ch of text) {
    if (VARIATION_SELECTOR.test(ch) && !PICTOGRAPHIC.test(prev)) count++;
    prev = ch;
  }
  return count;
}

/** Cuenta las letras y números del bloque «Mathematical Alphanumeric Symbols». */
export function countDecorative(text: string): number {
  let count = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0x1d400 && cp <= 0x1d7ff) count++;
  }
  return count;
}

/** Texto para buscar expresiones: NFKC (𝐏→P), minúsculas, sin acentos ni invisibles. */
export function normalizeForSearch(text: string): string {
  return text
    .normalize('NFKC')
    .replace(INVISIBLE_CHARS, '')
    .replace(/[\ufe00-\ufe0f]/g, '')
    .toLowerCase()
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .replace(/\s+/g, ' ');
}

const phraseRegex = (phrases: readonly string[]) =>
  new RegExp(`(?<![\\p{L}\\p{N}])(?:${phrases.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/ /g, '\\s+')).join('|')})(?![\\p{L}\\p{N}])`, 'gu');

/** Coincidencias distintas de una lista de expresiones (escritas sin acentos y en minúsculas). */
function findPhrases(text: string, phrases: readonly string[], skipNegated = false): string[] {
  const found = new Set<string>();
  for (const m of text.matchAll(phraseRegex(phrases))) {
    if (skipNegated) {
      const before = text.slice(Math.max(0, m.index - 60), m.index);
      if (/\b(nunca|jamas|never|no te (?:pediremos|pedimos|solicitaremos)|will not|won't|do not share|no compartas)\b/.test(before)) continue;
    }
    found.add(m[0].replace(/\s+/g, ' '));
  }
  return [...found];
}

export const FAKE_TRUST = [
  'trusted sender', 'trusted email', 'verified sender', 'safe sender', 'this email is safe', 'this message is safe',
  'this message was sent from a trusted', 'this message was sent by a trusted', 'secured by', 'verified by norton',
  'remitente de confianza', 'remitente verificado', 'remitente seguro', 'este correo es seguro', 'este mensaje es seguro',
  'mensaje verificado', 'correo verificado',
];

export const URGENCY = [
  'urgente', 'urgent', 'urgently', 'inmediatamente', 'de inmediato', 'immediately', 'immediate action', 'action required',
  'accion requerida', 'se requiere accion', 'ultimo aviso', 'ultima oportunidad', 'last chance', 'final reminder',
  'final notice', 'final warning', 'aviso final', 'within 24 hours', 'within 48 hours', 'en 24 horas', 'en 48 horas',
  'en las proximas 24 horas', 'en las proximas 48 horas', 'expires today', 'expira hoy', 'caduca hoy', 'will be closed',
  'will be suspended', 'will be deleted', 'will be removed', 'scheduled for removal', 'scheduled for deletion',
  'sera suspendida', 'sera bloqueada', 'sera cerrada', 'sera eliminada', 'seran eliminados', 'se eliminara',
  'account suspended', 'cuenta suspendida', 'cuenta bloqueada', 'account locked', 'account has been locked',
  'pending confirmation', 'pendiente de confirmacion', 'confirm now', 'verify now', 'act now', 'actua ahora',
  'compruebalo ahora', 'confirmalo ahora', 'respond immediately', 'responde inmediatamente', 'acciones legales',
  'legal action',
];

export const CREDENTIAL_TARGETS = [
  'contrasena', 'contrasenas', 'clave', 'password', 'passcode', 'pin', 'cvv', 'cvc', 'codigo de verificacion',
  'codigo de seguridad', 'verification code', 'security code', 'otp', 'one-time code', 'numero de tarjeta',
  'datos de tu tarjeta', 'datos de la tarjeta', 'card number', 'card details', 'datos bancarios', 'bank details',
  'credenciales', 'credentials', 'login details', 'datos de acceso', 'social security', 'seguridad social', 'dni',
  'pasaporte', 'passport',
];

const CREDENTIAL_ACTIONS = [
  'confirm your info', 'confirm your information', 'confirm your details', 'confirm your identity', 'verify your account',
  'verify your identity', 'verify your information', 'update your information', 'update your payment', 'update your billing',
  'confirma tus datos', 'confirma tu identidad', 'verifica tu cuenta', 'verifica tu identidad', 'actualiza tus datos',
  'actualiza tu metodo de pago', 'confirme sus datos', 'verifique su cuenta', 'actualice sus datos',
];

export const MONEY_LURE = [
  'has ganado', 'ha ganado', 'you have won', "you've won", 'winner', 'winning', 'ganador', 'ganadora',
  'congratulations', 'congratulation', 'felicidades', 'enhorabuena', 'premio', 'prize', 'lottery', 'loteria', 'jackpot',
  'free spins', 'giros gratis', 'tiradas gratis', 'welcome bonus', 'bono de bienvenida', 'paquete de bienvenida',
  'bonus', 'casino', 'payout', 'pago pendiente', 'payment pending', 'pending payment', 'inheritance', 'herencia',
  'beneficiario', 'beneficiary', 'anadidos a tu cuenta', 'added to your account', 'claim your',
  'reclama tu', 'reclamar tu', 'chosen one', 'has sido seleccionado', 'you have been selected', 'cash prize',
  'dinero gratis', 'free money', 'gift card', 'tarjeta regalo', 'investment opportunity', 'oportunidad de inversion',
  'guaranteed profit', 'ganancias garantizadas',
];

/** Vocabulario de facturas, cargos y suscripciones (el gancho del fraude telefónico). */
export const BILLING = [
  'invoice', 'factura', 'receipt', 'recibo', 'subscription', 'suscripcion', 'renewal', 'renovacion', 'auto-renewal',
  'renovacion automatica', 'order', 'pedido', 'purchase', 'compra', 'charged', 'charge', 'cargo', 'cobro',
  'se ha cobrado', 'has been charged', 'will be charged', 'se cargara', 'amount', 'importe', 'payment', 'transaction',
  'transaccion', 'membership', 'antivirus', 'geek squad', 'norton', 'mcafee', 'total protection', 'billing',
];

/** Frases que invitan a llamar para cancelar o reclamar. */
export const CALL_TO_ACTION = [
  'call us', 'call our', 'call the', 'call now', 'call immediately', 'give us a call', 'contact us at', 'reach us at',
  'helpline', 'help desk', 'billing department', 'customer support', 'customer care', 'toll free', 'toll-free',
  'llamanos', 'llame al', 'llama al', 'llamar al', 'contacta al', 'contacte al', 'atencion al cliente',
  'if you did not', "if you didn't", 'did not authorize', 'not authorized', 'to cancel', 'para cancelar',
  'cancel this', 'cancelar', 'dispute', 'refund', 'reembolso', 'si no reconoces', 'si no has realizado',
  'si no autorizaste',
];

/** Números de teléfono: internacionales, de EE. UU. (incluidos los gratuitos 8XX) y españoles. */
const PHONE =
  /(?<![\p{L}\p{N}])(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}|[6789]\d{2}[\s.]?\d{3}[\s.]?\d{3}|\d{3}[\s.]\d{2}[\s.]\d{2}[\s.]\d{2})(?![\p{L}\p{N}])/gu;

/** Teléfonos distintos del texto, sin fechas ni números de pedido obvios. */
export function findPhones(text: string): string[] {
  const found = new Set<string>();
  for (const m of text.matchAll(PHONE)) {
    const digits = m[0].replace(/\D/g, '');
    if (digits.length < 9 || digits.length > 15) continue;
    if (/^(\d)\1+$/.test(digits)) continue; // 0000000000
    // Debe tener algún separador o prefijo: una ristra de dígitos suele ser un identificador
    if (!/[\s.()+-]/.test(m[0]) && !/^(1?8(00|33|44|55|66|77|88))/.test(digits)) continue;
    found.add(m[0].trim());
  }
  return [...found];
}

/** Remitentes que envían avisos de entrega fallida de verdad. */
const MAILER = /^(mailer-daemon|postmaster|mail-daemon|mailerdaemon|bounce|bounces|noreply-dmarc-support)$/i;
const BOUNCE_SUBJECT =
  /(undeliverable|undelivered|delivery status notification|delivery failure|delivery has failed|mail delivery failed|failure notice|returned mail|returned to sender|message not delivered|no se (?:ha )?(?:podido|pudo) entregar|mensaje no entregado|notificacion de estado de entrega|correo devuelto)/;

const CRYPTO_CONTEXT = /(?<![\p{L}])(bitcoin|btc|ethereum|eth|usdt|crypto|cripto|wallet|monedero|cartera)(?![\p{L}])/u;
const CRYPTO_ADDRESS = /(?<![a-z0-9])(bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40})(?![a-zA-Z0-9])/;

/** Cabeceras que los filtros antispam usan para marcar un correo. */
function spamHeaders(email: ParsedEmail): string[] {
  const out: string[] = [];
  for (const h of email.headers) {
    const name = h.name.toLowerCase();
    const v = h.value.trim();
    if ((name === 'x-spam-flag' || name === 'x-spam' || name === 'x-spam-status') && /^yes\b/i.test(v)) {
      out.push(`${h.name}: ${v.slice(0, 80)}`);
    } else if (name === 'x-ms-exchange-organization-scl' && Number(v) >= 5) {
      out.push(`${h.name}: ${v}`);
    }
  }
  return out;
}

/** Parte local de la dirección sin los números finales ("ana.lopez22" → "ana.lopez"). */
export function usernameOf(address: string): string {
  return (address.split('@')[0] ?? '').replace(/\d+$/, '').toLowerCase();
}

export const contentAnalyzer = defineAnalyzer({
  id: 'content',
  title: 'Contenido y cabeceras',
  run(email) {
    const findings: Finding[] = [];
    const subject = getHeader(email.headers, 'subject')?.value ?? '';
    const from = firstAddress(getHeader(email.headers, 'from')?.raw);
    const to = firstAddress(getHeader(email.headers, 'to')?.raw);
    const fromName = from?.name ?? '';

    // 1. Texto ofuscado en el asunto o el nombre visible
    const invisibleChars = countInvisible(subject) + countInvisible(fromName);
    const decorativeChars = countDecorative(subject) + countDecorative(fromName);
    const cleanSubject = subject.normalize('NFKC').replace(INVISIBLE_CHARS, '').replace(/[\ufe00-\ufe0f]/g, '').replace(/\s+/g, ' ').trim();
    if (invisibleChars >= 3) {
      findings.push({
        rule: 'content.obfuscated-text',
        message: `El asunto o el nombre esconden ${invisibleChars} caracteres invisibles: sirven para despistar a los filtros antispam.`,
      });
    }
    if (decorativeChars >= 3) {
      findings.push({
        rule: 'content.obfuscated-text',
        message: `Usa ${decorativeChars} letras o números «decorativos» (𝐚𝐬í) en vez de normales, para que los filtros no lean «${cleanSubject.slice(0, 80)}».`,
      });
    }

    // Texto en el que buscar: asunto, nombre y cuerpo (visible y oculto)
    const bodyText = [...email.textBodies, ...email.htmlBodies.map(htmlToText)].join('\n').slice(0, MAX_TEXT);
    const text = normalizeForSearch(`${subject}\n${fromName}\n${bodyText}`);
    const keywords: KeywordGroup[] = [];

    // 2. Afirmaciones falsas de seguridad (en el texto o en cabeceras X- inventadas)
    const trust = findPhrases(text, FAKE_TRUST, true);
    if (trust.length) {
      keywords.push({ category: 'Falsa seguridad', words: trust });
      findings.push({
        rule: 'content.fake-trust',
        message: `Dice «${trust[0]}». Un correo legítimo no necesita asegurar que es de confianza; ningún proveedor añade ese aviso al texto.`,
      });
    }
    for (const h of email.headers) {
      if (/^x-/i.test(h.name) && findPhrases(normalizeForSearch(h.value), FAKE_TRUST).length) {
        findings.push({
          rule: 'content.fake-trust',
          message: `La cabecera ${h.name}: «${h.value.slice(0, 60)}» la ha puesto el propio remitente para parecer de confianza.`,
        });
      }
    }

    // 3. Peticiones de credenciales o datos
    const credentialWords = [
      ...findPhrases(text, CREDENTIAL_ACTIONS, true),
      ...findPhrases(text, CREDENTIAL_TARGETS, true).filter((w) =>
        new RegExp(`(introduce|introduzca|indica|indique|facilita|facilite|envia|envie|confirma|confirme|verifica|verifique|actualiza|actualice|escribe|enter|provide|send|confirm|verify|update|reply with|responde con)\\b.{0,40}${w}`).test(text),
      ),
    ];
    if (credentialWords.length) {
      keywords.push({ category: 'Pide datos', words: credentialWords });
      findings.push({
        rule: 'content.credentials',
        message: `Te pide datos: «${credentialWords.slice(0, 3).join('», «')}». Ninguna empresa seria los pide por correo.`,
      });
    }

    // 4. Prisa o amenazas
    const urgency = findPhrases(text, URGENCY);
    if (urgency.length) {
      keywords.push({ category: 'Prisa o amenaza', words: urgency });
      findings.push({ rule: 'content.urgency', message: `Mete presión: «${urgency.slice(0, 4).join('», «')}».` });
    }

    // 5. Ganchos de dinero (al menos dos expresiones distintas)
    const money = findPhrases(text, MONEY_LURE);
    if (money.length >= 2) {
      keywords.push({ category: 'Dinero o premios', words: money });
      findings.push({ rule: 'content.money-lure', message: `Promete dinero o premios: «${money.slice(0, 4).join('», «')}».` });
    }

    // 6. Direcciones de criptomonedas (extorsiones tipo "te he grabado, paga en bitcoin")
    if (CRYPTO_CONTEXT.test(text)) {
      const wallet = CRYPTO_ADDRESS.exec(bodyText.normalize('NFKC'));
      if (wallet) {
        findings.push({
          rule: 'content.crypto',
          message: `Incluye la dirección de criptomonedas ${wallet[1]!.slice(0, 12)}…: los pagos así no se pueden reclamar ni deshacer.`,
        });
      }
    }

    // 6b. Fraude telefónico («callback phishing»): factura falsa + «llama a este número para cancelar»
    const phones = findPhones(bodyText.normalize('NFKC'));
    if (phones.length) {
      const billing = findPhrases(text, BILLING);
      const callToAction = findPhrases(text, CALL_TO_ACTION);
      if (billing.length >= 2 && callToAction.length) {
        keywords.push({ category: 'Llamada de vuelta', words: [...billing.slice(0, 3), ...callToAction.slice(0, 2)] });
        findings.push({
          rule: 'content.callback',
          message: `Habla de un cargo o suscripción («${billing.slice(0, 2).join('», «')}») y te da un teléfono (${phones[0]}) para «cancelarlo»: al llamar, un estafador te pedirá datos bancarios o que instales un programa de control remoto.`,
        });
      }
    }

    // 7. Te llama por la parte de tu dirección (no saben tu nombre real)
    const username = to?.address ? usernameOf(to.address) : '';
    if (username.length >= 4 && !/^(info|admin|contact|contacto|hola|hello|me|ventas|sales|soporte|support)$/.test(username)) {
      const re = new RegExp(`(?<![\\p{L}\\p{N}])${username.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\p{L}\\p{N}@.])`, 'u');
      const where = re.test(normalizeForSearch(subject)) ? 'el asunto' : re.test(text) ? 'el texto' : null;
      if (where) {
        findings.push({
          rule: 'content.username-greeting',
          message: `Usa «${username}» (la parte de tu dirección de correo) en ${where} en vez de tu nombre: lo han sacado de tu dirección.`,
        });
      }
    }

    // 8. El asunto nombra una marca y el remitente no es de esa marca
    const fromReg = from?.domain ? registrableDomain(toUnicodeHost(from.domain)) : '';
    if (fromReg) {
      for (const brand of brandsMentioned(cleanSubject)) {
        if (!brand.domains.includes(fromReg)) {
          findings.push({
            rule: 'content.brand-subject',
            message: `El asunto menciona a ${brand.name}, pero el correo viene de ${from!.domain}.`,
          });
        }
      }
    }

    // 9. Texto escondido con estilos
    const hidden = email.htmlBodies.map(hiddenText).join(' ');
    if (hidden.length >= 80) {
      findings.push({
        rule: 'content.hidden-text',
        message: `El HTML esconde ${hidden.length} caracteres de texto que no ves (p. ej. «${hidden.slice(0, 50)}…»): relleno para engañar a los filtros.`,
      });
    }

    // 10. Casi todo es imagen
    const visibleChars = normalizeForSearch(email.htmlBodies.map(htmlToText).join(' ')).replace(/\s/g, '').length;
    if (email.htmlBodies.length && !email.textBodies.some((t) => t.trim().length > 50) && visibleChars < 40 && /<img\b/i.test(email.htmlBodies.join(''))) {
      findings.push({ rule: 'content.image-only', message: 'El mensaje casi no tiene texto: va en imágenes, que los filtros no pueden leer.' });
    }

    // 11. Cabeceras
    const spam = spamHeaders(email);
    if (spam.length) {
      findings.push({ rule: 'headers.spam-flag', message: `Un filtro antispam lo marcó: ${spam.join(' · ')}.` });
    }
    const messageId = getHeader(email.headers, 'message-id')?.value.trim() ?? '';
    if (!messageId) {
      findings.push({ rule: 'headers.message-id', message: 'No tiene Message-ID: los servidores de correo normales siempre lo ponen.' });
    } else if (/smtpin_added_(broken|missing)/i.test(messageId)) {
      findings.push({
        rule: 'headers.message-id',
        message: 'El Message-ID lo añadió el servidor que lo recibió porque faltaba o estaba roto: típico de envíos masivos hechos a mano.',
      });
    }
    if (/^(?:\W|_)*(re|rv|fw|fwd|aw)\s*:/i.test(normalizeForSearch(cleanSubject).replace(/[^\p{L}\p{N}:\s]/gu, ' ').trim())) {
      if (!getHeader(email.headers, 'in-reply-to') && !getHeader(email.headers, 'references')) {
        findings.push({
          rule: 'headers.fake-reply',
          message: 'El asunto empieza por «Re:» o «Fwd:» pero no responde a ningún correo anterior: es para que parezca una conversación.',
        });
      }
    }
    // Aviso de entrega fallida falso: los de verdad los manda el servidor (MAILER-DAEMON) con Return-Path vacío
    const contentType = getHeader(email.headers, 'content-type')?.value.toLowerCase() ?? '';
    const looksLikeBounce = /multipart\/report/.test(contentType) || BOUNCE_SUBJECT.test(normalizeForSearch(cleanSubject));
    const returnPath = getHeader(email.headers, 'return-path')?.value.trim() ?? '';
    const fromLocal = (from?.address ?? '').split('@')[0] ?? '';
    if (looksLikeBounce && !MAILER.test(fromLocal) && !/^<?\s*>?$/.test(returnPath)) {
      findings.push({
        rule: 'headers.fake-bounce',
        message: `Se presenta como un aviso de entrega fallida (${/multipart\/report/.test(contentType) ? 'tipo multipart/report' : 'por el asunto'}), pero lo envía ${from?.address ?? 'un remitente cualquiera'} y no el servidor de correo: es un disfraz para que los filtros lo dejen pasar.`,
      });
    }
    if (email.warnings.length) {
      findings.push({
        rule: 'headers.malformed',
        message: `La estructura del correo está rota (${email.warnings[0]}). Los programas de correo normales no generan esto.`,
      });
    }
    if (!getHeader(email.headers, 'date')) {
      findings.push({ rule: 'headers.missing-date', message: 'No tiene cabecera Date.' });
    }
    const toRaw = getHeader(email.headers, 'to')?.raw ?? '';
    if (!toRaw.trim() || /undisclosed|no revelados|destinatarios ocultos/i.test(toRaw)) {
      findings.push({ rule: 'headers.undisclosed', message: 'No aparece ningún destinatario: te llegó en copia oculta, como a muchos otros.' });
    }

    const data: ContentData = { cleanSubject, invisibleChars, decorativeChars, hiddenTextChars: hidden.length, keywords, spamHeaders: spam };
    return { findings, data };
  },
});
