import { firstAddress } from '../parser/address';
import { getHeader } from '../parser/headers';
import type { ParsedEmail } from '../parser/types';
import { brandOfDomain, brandsMentioned, foldConfusables, registrableDomain, toUnicodeHost } from '../utils/domains';
import { hiddenInsideWords, hiddenText, htmlToText, INVISIBLE_CHARS, scanHtml, stripHidden } from '../utils/html';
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
  return foldConfusables(text.normalize('NFKC'))
    .replace(INVISIBLE_CHARS, '')
    .replace(/[\ufe00-\ufe0f]/g, '')
    .toLowerCase()
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .replace(/\s+/g, ' ');
}

const LATIN = /\p{Script=Latin}/u;
const OTHER_SCRIPT = /[\p{Script=Cyrillic}\p{Script=Greek}]/u;

/** Palabras que mezclan letras latinas con cirílicas o griegas («сontraseña» con «с» cirílica). */
export function mixedScriptWords(text: string): string[] {
  const found = new Set<string>();
  for (const [word] of text.normalize('NFKC').matchAll(/\p{L}{3,}/gu)) {
    if (LATIN.test(word) && OTHER_SCRIPT.test(word)) found.add(word);
    if (found.size >= 10) break;
  }
  return [...found];
}

const LEET: Record<string, string> = { '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's' };
/** Palabras que, escritas con números, delatan la intención de esquivar filtros. */
const LEET_WATCH = new Set([
  'contrasena', 'password', 'cuenta', 'account', 'verifica', 'verify', 'verificar', 'confirma', 'confirm', 'banco', 'bank',
  'seguridad', 'security', 'suspendida', 'suspended', 'bloqueada', 'tarjeta', 'login', 'acceso', 'paypal', 'urgente',
  'urgent', 'pago', 'payment', 'factura', 'invoice', 'premio', 'prize', 'bitcoin', 'senha', 'compte', 'clave', 'usuario',
  'caduca', 'expira', 'gratis', 'free', 'casino', 'bonus', 'ganador', 'winner',
]);

/**
 * Deshace el «leetspeak» de las palabras con números entre letras (c0ntraseña → contraseña).
 * Devuelve el texto corregido y las palabras sospechosas que tenían ese truco.
 */
export function unLeet(text: string): { text: string; words: string[] } {
  const words = new Set<string>();
  const out = text.replace(/[\p{L}\p{N}@$]+/gu, (token) => {
    if (!/\p{L}[\d@$]+\p{L}/u.test(token) || !/^[\p{L}\d@$]+$/u.test(token)) return token;
    const plain = token.replace(/[\d@$]/g, (c) => LEET[c] ?? c);
    if (LEET_WATCH.has(plain)) words.add(token);
    return plain;
  });
  return { text: out, words: [...words] };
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
  'legal action', 'will expire', 'expires in', 'expira en', 'caducara', 'antes de manana', 'hoy mismo',
  'antes del viernes', 'antes del lunes', 'antes de fin de mes', 'antes de que acabe el dia', 'by friday', 'before friday', 'by end of day', 'by the end of the day', 'perderas el acceso', 'perdera el acceso', 'lose access', 'dejaras de recibir', 'stop receiving',
  // Portugués y francés
  'sera suspensa', 'sera bloqueada', 'em 24 horas', 'em 48 horas', 'imediatamente', 'urgente!', 'sera suspendu',
  'sera bloque', 'sera ferme', 'sous 24 heures', 'sous 48 heures', 'dans les 24 heures', 'immediatement',
];

export const CREDENTIAL_TARGETS = [
  'contrasena', 'contrasenas', 'clave', 'password', 'passcode', 'pin', 'cvv', 'cvc', 'codigo de verificacion',
  'codigo de seguridad', 'verification code', 'security code', 'otp', 'one-time code', 'numero de tarjeta',
  'datos de tu tarjeta', 'datos de la tarjeta', 'card number', 'card details', 'datos bancarios', 'bank details',
  'credenciales', 'credentials', 'login details', 'datos de acceso', 'social security', 'seguridad social', 'dni',
  'pasaporte', 'passport', 'usuario y contrasena', 'nombre de usuario', 'username', 'contrasenya',
  // Portugués y francés
  'senha', 'dados bancarios', 'dados do cartao', 'mot de passe', 'coordonnees bancaires', 'identifiants',
];

const CREDENTIAL_ACTIONS = [
  'confirm your info', 'confirm your information', 'confirm your details', 'confirm your identity', 'verify your account',
  'verify your identity', 'verify your information', 'update your information', 'update your payment', 'update your billing',
  'confirma tus datos', 'confirma tu identidad', 'verifica tu cuenta', 'verifica tu identidad', 'actualiza tus datos',
  'actualiza tu metodo de pago', 'confirme sus datos', 'verifique su cuenta', 'actualice sus datos',
  'valida tu cuenta', 'valide su cuenta', 'validar su cuenta', 'validate your account', 'accede con tu cuenta',
  'inicia sesion para verificar', 'sign in to verify', 'log in to verify', 'login to verify',
  // Portugués y francés
  'confirme seus dados', 'verifique sua conta', 'atualize seus dados', 'confirme sua identidade',
  'confirmez votre identite', 'verifiez votre compte', 'mettre a jour vos informations', 'confirmer vos informations',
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

/**
 * Pretextos clásicos del phishing. Cada tema se agrupa con una etiqueta para el mensaje.
 * Los de marcas (documento compartido, pago no reconocido) no cuentan si el remitente
 * es de verdad de una marca conocida.
 */
export const PRETEXTS: [theme: string, phrases: string[]][] = [
  ['buzón lleno o mensajes retenidos', [
    'buzon lleno', 'buzon esta lleno', 'buzon de correo esta lleno', 'capacidad de tu buzon', 'capacidad del buzon',
    'capacidad de su buzon', 'mailbox is full', 'mailbox full', 'mailbox quota', 'mailbox storage', 'storage is full',
    'storage full', 'almacenamiento lleno', 'almacenamiento esta lleno', 'mensajes retenidos', 'mensajes pendientes de entrega',
    'held messages', 'pending messages', 'messages on hold', 'ampliar almacenamiento', 'ampliar el espacio',
    'upgrade your storage', 'increase your storage', 'caixa de correio cheia', 'boite de reception pleine',
  ]],
  ['documento compartido o para firmar', [
    'ha compartido un archivo', 'ha compartido un documento', 'te ha compartido', 'compartido contigo',
    'shared a file with you', 'shared a document with you', 'shared a folder with you', 'has shared a',
    'te han enviado un documento', 'sent you a document', 'review and sign', 'revisar y firmar', 'documento para firmar',
    'document for signature', 'please docusign', 'completa con docusign', 'complete with docusign', 'secure document',
    'documento seguro', 'encrypted message', 'mensaje cifrado', 'secure message', 'mensaje seguro',
    'compartilhou um arquivo', 'a partage un document',
  ]],
  ['contraseña que caduca', [
    'password expires', 'password will expire', 'password has expired', 'password expiry', 'password expiration',
    'keep your current password', 'keep same password', 'keep the same password', 'keep current password',
    'mantener la misma contrasena', 'mantener tu contrasena', 'mantener la contrasena', 'contrasena caduca',
    'contrasena caducara', 'contrasena expira', 'contrasena ha caducado', 'contrasena expirara', 'senha expira',
    'senha expirou', 'mot de passe expire', 'mot de passe a expire',
  ]],
  ['mensaje de voz o fax', [
    'mensaje de voz', 'voicemail', 'voice message', 'voice mail', 'fax recibido', 'new fax', 'nuevo fax',
    'fax received', 'missed call', 'llamada perdida', 'audio message', 'mensaje de audio',
  ]],
  ['paquete retenido o tasas de envío', [
    'paquete retenido', 'envio retenido', 'pedido retenido', 'paquete esta retenido', 'envio esta retenido',
    'package on hold', 'parcel on hold', 'shipment on hold', 'package is on hold', 'intento de entrega',
    'delivery attempt', 'tasa de aduanas', 'tasas de aduanas', 'pago de aduanas', 'gastos de aduana', 'customs fee',
    'customs duty', 'redelivery', 'reprogramar la entrega', 'reschedule delivery', 'reschedule your delivery',
    'direccion incompleta', 'incomplete address', 'encomenda retida', 'colis en attente', 'frais de douane',
  ]],
  ['verificación en dos pasos o QR', [
    'autenticacion multifactor', 'autenticacion en dos pasos', 'verificacion en dos pasos', 'autenticacion de dos factores',
    'two-factor authentication', 'two factor authentication', 'multi-factor authentication', 'multifactor authentication',
    'mfa', '2fa',
  ]],
  ['actividad sospechosa en tu cuenta', [
    'actividad sospechosa', 'actividad inusual', 'movimiento inusual', 'movimientos inusuales', 'inicio de sesion inusual',
    'unusual activity', 'suspicious activity', 'unusual sign-in', 'unusual sign in', 'unusual login', 'suspicious login',
    'acceso no autorizado', 'unauthorized access', 'unauthorized transaction', 'transaccion no autorizada',
    'atividade suspeita', 'atividade incomum', 'activite inhabituelle', 'activite suspecte',
  ]],
  ['pago o compra que no reconoces', [
    'cancelar pago', 'cancelar el pago', 'cancel payment', 'cancel this payment', 'cancel the payment', 'cancel transaction',
    'cancelar la transaccion', 'if you did not make this', 'if you did not authorize', "if you didn't make",
    'si no has realizado esta', 'si no reconoces este', 'si no reconoces esta', 'no fuiste tu',
  ]],
  ['factura o pago pendiente', [
    'factura pendiente', 'factura vencida', 'facturas pendientes', 'pending invoice', 'overdue invoice', 'unpaid invoice',
    'outstanding invoice', 'remittance advice', 'payment advice', 'aviso de pago', 'comprobante de transferencia',
    'transfer confirmation', 'swift copy', 'copia swift', 'proof of payment', 'justificante de pago', 'fatura em atraso',
    'facture impayee',
  ]],
  ['nómina o recursos humanos', [
    'revision salarial', 'salary review', 'salary increase', 'salary adjustment', 'aumento de sueldo', 'ajuste salarial',
    'payroll update', 'actualizacion de nomina', 'bonus payment', 'pago del bonus', 'employee handbook',
    'manual del empleado', 'evaluacion de desempeno', 'performance review', 'benefits enrollment', 'open enrollment',
  ]],
];

/** Fraude del CEO / BEC: el gancho («¿estás disponible?») y lo que de verdad piden (dinero o cuentas). */
export const BEC_HOOK = [
  'estas disponible', 'esta disponible?', 'are you available', 'are you at your desk', 'estas en la oficina',
  'necesito que me hagas un favor', 'necesito un favor', 'hazme un favor', 'i need a favor', 'quick favor',
  'favor discreto', 'discreto', 'discreet', 'confidencial', 'confidential', 'estoy en una reunion', "i'm in a meeting",
  'im in a meeting', 'no puedo hablar', "can't talk", 'cannot talk', 'cuanto antes', 'asap', 'urgente', 'urgent',
  'he cambiado de banco', 'cambiado de banco', 'changed my bank', 'que datos necesitas', 'what do you need',
];
export const BEC_MONEY = [
  'tarjetas regalo', 'tarjeta regalo', 'gift cards', 'gift card', 'envia los codigos', 'enviame los codigos',
  'send me the codes', 'rasca la tarjeta', 'scratch the card', 'transferencia urgente', 'urgent wire', 'wire transfer',
  'urgent transfer', 'cambio de cuenta bancaria', 'nueva cuenta bancaria', 'nuevo iban', 'mi nueva cuenta',
  'new bank account', 'new account details', 'update my direct deposit', 'direct deposit', 'deposito directo',
  'cambio de cuenta de nomina', 'la nomina de este mes', 'my paycheck', 'payroll account', 'cuenta de la nomina',
];

/** Fraude por adelantado («419»): herencias, fondos bloqueados, porcentajes. */
export const ADVANCE_FEE = [
  'difunto', 'fallecido', 'deceased', 'late client', 'next of kin', 'pariente mas cercano', 'sin beneficiario',
  'without beneficiary', 'no beneficiary', 'unclaimed', 'sin reclamar', 'fondos', 'the funds', 'transferir los fondos',
  'transfer the funds', 'barrister', 'abogado', 'attorney', 'diplomat', 'diplomatico', 'consignment', 'compartir el',
  'share the', 'nombre completo', 'full name', 'total confidencialidad', 'strict confidence', 'million dollars',
  'millones de dolares', 'usd', 'mutual benefit', 'beneficio mutuo', 'business proposal', 'propuesta de negocio',
  'widow', 'viuda', 'charity', 'caridad', 'compensation fund', 'fondo de compensacion',
];

/** Sin alguna de estas no es un «timo nigeriano» (abogados y fondos aparecen en correos normales). */
const ADVANCE_FEE_CORE = [
  'difunto', 'fallecido', 'deceased', 'late client', 'next of kin', 'pariente mas cercano', 'sin beneficiario',
  'without beneficiary', 'no beneficiary', 'unclaimed', 'sin reclamar', 'barrister', 'consignment', 'compartir el',
  'share the', 'business proposal', 'propuesta de negocio', 'compensation fund', 'fondo de compensacion', 'widow', 'viuda',
];

/** Extorsión («te he grabado»), con o sin dirección de bitcoin. */
export const EXTORTION = [
  'te he grabado', 'te grabe', 'he grabado', 'i recorded you', 'recorded you', 'i have recorded', 'webcam', 'tu camara',
  'your camera', 'webs para adultos', 'paginas para adultos', 'sitios para adultos', 'adult websites', 'adult sites',
  'porn', 'porno', 'pornografia', 'hackeado tu dispositivo', 'hackeado tu', 'hacked your device', 'hacked your',
  'acceso a tu dispositivo', 'access to your device', 'malware', 'troyano', 'trojan', 'todos tus contactos',
  'all your contacts', 'your contacts', 'tus contactos', 'enviare el video', 'send the video', 'publicare',
  'no contactes con la policia', 'no intentes contactar con la policia', 'contact the police', 'policia', 'police',
  'en bitcoin', 'in bitcoin', 'bitcoin', 'btc', '48 horas', '48 hours', 'tu contrasena es', 'your password is',
];

/** Sin alguna de estas no es una extorsión (puede ser un aviso que habla de ellas). */
const EXTORTION_CORE = [
  'te he grabado', 'te grabe', 'he grabado', 'i recorded you', 'recorded you', 'i have recorded', 'hackeado tu',
  'hacked your', 'acceso a tu dispositivo', 'access to your device', 'enviare el video', 'send the video',
];

/** Productos típicos del spam masivo. */
export const SPAM_OFFER = [
  'iptv', 'live tv channels', 'canales de tv', 'canales en directo', 'fire stick', 'firestick', 'm3u',
  'subscription 1 year', '12 months subscription', 'suscripcion 1 ano', 'movies & series',
  'movies and series', 'peliculas y series', 'seo services', 'servicios seo', 'first page of google',
  'primera pagina de google', 'backlinks', 'web design services', 'viagra', 'cialis', 'weight loss',
  'perder peso', 'replica watches', 'relojes replica', 'casino', 'free spins', 'lead generation', 'email list',
  'business database', 'base de datos de empresas', 'guest post',
];

/** Frases que piden escanear un código QR. */
const QR_PHRASES = [
  'escanea el codigo qr', 'escanee el codigo qr', 'escanea este codigo qr', 'escanea el qr', 'escanear el codigo qr',
  'scan the qr code', 'scan this qr code', 'scan the qr', 'scan the code', 'scan the barcode', 'codigo qr', 'qr code',
  'escaneie o codigo qr', 'scannez le code qr',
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

    // Texto en el que buscar: asunto, nombre y cuerpo visible (lo oculto con estilos se quita:
    // si no, «con<span hidden>xq</span>traseña» se leería «conxqtraseña»). También se lee el texto
    // de las invitaciones de calendario adjuntas, que llegan con su propio enlace.
    const calendarText = email.attachments
      .filter((a) => /calendar/i.test(a.contentType) || /\.ics$/i.test(a.filename))
      .map((a) => new TextDecoder().decode(a.data.subarray(0, 100_000)).replace(/\r?\n[ \t]/g, '').replace(/\\n/g, '\n'));
    const bodyText = [...email.textBodies, ...email.htmlBodies.map((h) => htmlToText(stripHidden(h))), ...calendarText].join('\n').slice(0, MAX_TEXT);
    const plainText = normalizeForSearch(`${subject}\n${fromName}\n${bodyText}`);
    const leet = unLeet(plainText);
    const text = leet.text;
    const keywords: KeywordGroup[] = [];
    const mixed = mixedScriptWords(`${subject}\n${fromName}\n${bodyText}`);
    if (mixed.length) {
      findings.push({
        rule: 'content.obfuscated-text',
        message: `Hay palabras que mezclan letras latinas con cirílicas o griegas que se ven iguales (p. ej. «${mixed[0]}»): es un truco para que los filtros no lean el texto.`,
      });
    }
    if (leet.words.length) {
      findings.push({
        rule: 'content.obfuscated-text',
        message: `Escribe palabras con números en lugar de letras («${leet.words.slice(0, 3).join('», «')}») para esquivar los filtros.`,
      });
    }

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
        new RegExp(`(introduce|introduzca|introducir|indica|indique|facilita|facilite|envia|envie|confirma|confirme|confirmar|verifica|verifique|verificar|actualiza|actualice|valida|valide|validar|proporciona|proporcione|escribe|enter|provide|send|confirm|verify|update|validate|reply with|responde con|confirmez|confirmer|verifiez|saisissez|fournir|informe|atualize|digite)\\b.{0,40}${w}`).test(text),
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

    // 5b. Pretextos típicos (los de marcas no cuentan si el remitente es de verdad esa marca)
    const fromRegDomain = from?.domain ? registrableDomain(toUnicodeHost(from.domain)) : '';
    const senderIsBrand = fromRegDomain ? brandOfDomain(fromRegDomain) !== null : false;
    // Un pretexto sin nada que pulsar ni abrir (un aviso interno que habla de estafas) no cuenta
    const hasAction =
      email.attachments.length > 0 ||
      email.htmlBodies.some((h) => {
        const scan = scanHtml(h);
        return scan.anchors.some((a) => /^\s*(https?:|\/\/|www\.)/i.test(a.href)) || scan.embeds.length > 0 || scan.forms.length > 0;
      }) ||
      email.textBodies.some((t) => /\b(https?:\/\/|www\.)\S/i.test(t)) ||
      (findPhrases(text, QR_PHRASES).length > 0 && email.htmlBodies.some((h) => /<img\b/i.test(h)));
    const pretexts = senderIsBrand || !hasAction ? [] : PRETEXTS.map(([theme, phrases]) => ({ theme, found: findPhrases(text, phrases) })).filter((p) => p.found.length);
    if (pretexts.length) {
      keywords.push({ category: 'Pretexto', words: pretexts.flatMap((p) => p.found).slice(0, 6) });
      findings.push({
        rule: 'content.pretext',
        message: `Usa un pretexto muy típico del phishing (${pretexts.map((p) => p.theme).join('; ')}): «${pretexts[0]!.found[0]}».`,
      });
    }
    const impersonated = senderIsBrand ? [] : brandsMentioned(fromName);
    if (credentialWords.length && (urgency.length || pretexts.length)) {
      findings.push({
        rule: 'content.combo',
        message: `Junta la petición de datos con ${urgency.length ? 'prisas o amenazas' : 'un pretexto típico'}: es la fórmula clásica del phishing.`,
      });
    } else if (pretexts.length && impersonated.length) {
      findings.push({
        rule: 'content.combo',
        message: `Firma como ${impersonated[0]!.name} sin escribir desde su dominio y usa un pretexto típico con un enlace o adjunto: es la fórmula clásica del phishing.`,
      });
    }

    // 5c. Fraude del CEO, fraude por adelantado, extorsión y spam (al menos dos expresiones)
    const becMoney = findPhrases(text, BEC_MONEY);
    const bec = [...becMoney, ...findPhrases(text, BEC_HOOK)];
    if (becMoney.length && bec.length >= 2) {
      keywords.push({ category: 'Fraude del CEO', words: bec });
      findings.push({
        rule: 'content.bec',
        message: `Pide un favor con dinero o datos bancarios («${bec.slice(0, 3).join('», «')}»). Antes de pagar o cambiar una cuenta, confírmalo por teléfono con esa persona.`,
      });
    }
    const advance = findPhrases(text, ADVANCE_FEE);
    const advanceCore = findPhrases(text, ADVANCE_FEE_CORE);
    if (advanceCore.length && (advance.length >= 3 || (advance.length >= 2 && money.length))) {
      keywords.push({ category: 'Fraude por adelantado', words: advance });
      findings.push({
        rule: 'content.advance-fee',
        message: `Habla de herencias, fondos o porcentajes («${advance.slice(0, 3).join('», «')}»): es el «timo nigeriano», que acaba pidiendo pagos por adelantado.`,
      });
    }
    const extortion = findPhrases(text, EXTORTION);
    if (extortion.length >= 3 && findPhrases(text, EXTORTION_CORE).length) {
      keywords.push({ category: 'Extorsión', words: extortion });
      findings.push({
        rule: 'content.extortion',
        message: `Es una extorsión («${extortion.slice(0, 3).join('», «')}»). Son envíos masivos: no tienen ningún vídeo. No pagues ni respondas.`,
      });
    }
    const spamOffer = findPhrases(text, SPAM_OFFER);
    if (spamOffer.length >= 2) {
      keywords.push({ category: 'Spam', words: spamOffer });
      findings.push({ rule: 'content.spam-offer', message: `Anuncia productos típicos del spam: «${spamOffer.slice(0, 4).join('», «')}».` });
    }

    // 5d. Quishing: un código QR para «reactivar» la cuenta (el enlace va dentro de la imagen)
    const qr = findPhrases(text, QR_PHRASES);
    const hasImage = email.htmlBodies.some((h) => /<img\b/i.test(h)) || email.attachments.some((a) => /^image\//i.test(a.contentType));
    const accountContext = urgency.length || credentialWords.length || pretexts.length || /\b(cuenta|account|acceso|access|contrasena|password|autenticacion|authentication|sesion|login|conta|compte)\b/.test(text);
    if (qr.length && hasImage && accountContext) {
      findings.push({
        rule: 'content.quishing',
        message: 'Te pide escanear un código QR para acceder a tu cuenta: el enlace va dentro de la imagen para que los filtros no lo vean, y en el móvil no tienes las protecciones del ordenador.',
      });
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
    const splitWords = email.htmlBodies.reduce((n, h) => n + hiddenInsideWords(h), 0);
    if (splitWords) {
      findings.push({
        rule: 'content.hidden-text',
        message: `Mete ${splitWords} trozo(s) de texto oculto en mitad de las palabras: tú lees «contraseña», pero los filtros leen otra cosa.`,
      });
    }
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

    // 10b. Asunto gritando
    const letters = cleanSubject.replace(/[^\p{L}]/gu, '');
    if (letters.length >= 15 && cleanSubject.split(/\s+/).length >= 3 && letters === letters.toUpperCase() && letters !== letters.toLowerCase()) {
      findings.push({ rule: 'content.shouting', message: `El asunto está todo en mayúsculas («${cleanSubject.slice(0, 60)}»), como el spam.` });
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
