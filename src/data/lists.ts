/** Proveedores de correo gratuito: cualquiera puede crear una cuenta. */
export const FREE_PROVIDERS = new Set([
  'gmail.com', 'googlemail.com', 'outlook.com', 'outlook.es', 'hotmail.com', 'hotmail.es', 'live.com',
  'msn.com', 'yahoo.com', 'yahoo.es', 'ymail.com', 'icloud.com', 'me.com', 'aol.com', 'gmx.com', 'gmx.es',
  'mail.com', 'proton.me', 'protonmail.com', 'zoho.com', 'yandex.com', 'tutanota.com', 'tuta.io',
]);

/** Palabras que, en el nombre visible, hacen pensar en una empresa o un departamento. */
export const CORPORATE_WORDS = [
  'soporte', 'support', 'seguridad', 'security', 'servicio', 'service', 'atencion', 'cliente', 'clientes',
  'facturacion', 'billing', 'administracion', 'administrador', 'admin', 'banco', 'bank', 'equipo', 'team',
  'departamento', 'notificaciones', 'notificacion', 'noreply', 'no reply', 'cuenta', 'cuentas', 'account',
  'rrhh', 'recursos humanos', 'helpdesk', 'tesoreria', 'pagos', 'payments', 'oficial',
  // Cargos que se suplantan en el fraude del CEO
  'director', 'directora', 'ceo', 'cfo', 'gerente', 'presidente', 'presidenta', 'consejero delegado', 'managing director',
];

/** Acortadores de URL: ocultan el destino real del enlace. */
export const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly',
  'shorturl.at', 'rb.gy', 't.ly', 'tiny.cc', 's.id', 'bl.ink', 'lnkd.in', 'shorte.st', 'v.gd', 'qrco.de',
]);

/** TLD muy usados en campañas de phishing por ser baratos o confundibles. */
export const RISKY_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'click', 'link', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'support', 'rest',
  'cam', 'icu', 'buzz', 'monster', 'sbs', 'cfd', 'lol', 'quest', 'country', 'kim', 'live', 'fit', 'loan',
]);

/** Sufijos de dos niveles más comunes (para sacar el dominio registrable). */
export const MULTI_LEVEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.es', 'org.es', 'gob.es', 'nom.es', 'edu.es', 'com.mx', 'gob.mx',
  'com.ar', 'gob.ar', 'com.br', 'com.co', 'com.pe', 'com.ve', 'com.uy', 'cl.cl', 'co.jp', 'com.au', 'co.nz',
  'co.in', 'com.tr', 'co.za', 'com.cn',
]);

/** Extensiones que pueden ejecutar código al abrirse. */
export const DANGEROUS_EXTENSIONS = new Set([
  'exe', 'scr', 'com', 'pif', 'bat', 'cmd', 'msi', 'msix', 'msp', 'cpl', 'dll', 'js', 'jse', 'vbs', 'vbe',
  'wsf', 'wsh', 'hta', 'ps1', 'psm1', 'jar', 'lnk', 'url', 'reg', 'chm', 'iso', 'img', 'vhd', 'vhdx',
  'html', 'htm', 'shtml', 'xhtml', 'svg', 'xll', 'appx', 'appxbundle', 'one', 'application', 'gadget', 'scf',
]);

/** Extensiones de Office que admiten macros. */
export const MACRO_EXTENSIONS = new Set(['docm', 'dotm', 'xlsm', 'xltm', 'xlam', 'pptm', 'potm', 'ppam', 'sldm']);

/** Extensiones "inofensivas" que se usan como cebo en las dobles extensiones. */
export const DECOY_EXTENSIONS = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'jpg', 'jpeg', 'png', 'gif', 'zip', 'rar',
  'mp3', 'mp4', 'csv', 'odt', 'rtf',
]);

/** Tipos MIME esperados para cada extensión (para detectar incoherencias). */
export const EXTENSION_MIME: Record<string, string[]> = {
  pdf: ['application/pdf'],
  doc: ['application/msword'],
  docx: ['application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
  xls: ['application/vnd.ms-excel'],
  xlsx: ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
  ppt: ['application/vnd.ms-powerpoint'],
  pptx: ['application/vnd.openxmlformats-officedocument.presentationml.presentation'],
  jpg: ['image/jpeg', 'image/jpg', 'image/pjpeg'],
  jpeg: ['image/jpeg', 'image/jpg', 'image/pjpeg'],
  png: ['image/png'],
  gif: ['image/gif'],
  zip: ['application/zip', 'application/x-zip-compressed', 'application/x-zip'],
  txt: ['text/plain'],
  csv: ['text/csv', 'text/plain', 'application/vnd.ms-excel'],
  ics: ['text/calendar'],
};

/** Tipos MIME genéricos que no permiten sacar conclusiones. */
export const GENERIC_MIME = new Set(['application/octet-stream', 'application/x-download', 'application/download', 'binary/octet-stream']);

/**
 * Alojamientos gratuitos o de almacenamiento donde cualquiera puede publicar una
 * página. Los usan mucho para colgar formularios de phishing con un dominio
 * "de confianza" (p. ej. storage.googleapis.com). Se compara el host o su sufijo.
 */
export const FREE_HOSTING = [
  'storage.googleapis.com', 'storage.cloud.google.com', 'firebasestorage.googleapis.com', 'web.app', 'firebaseapp.com',
  'sites.google.com', 'forms.gle', 'script.google.com', 'blob.core.windows.net', 'web.core.windows.net',
  'azurewebsites.net', 'r2.dev', 'pages.dev', 'workers.dev', 'trycloudflare.com', 'netlify.app', 'vercel.app',
  'github.io', 'gitlab.io', 'glitch.me', 'replit.app', 'repl.co', 'onrender.com', 'herokuapp.com', 'fly.dev',
  '000webhostapp.com', 'weebly.com', 'wixsite.com', 'blogspot.com', 'wordpress.com', 'webflow.io', 'framer.app',
  'carrd.co', 'jimdosite.com', 'square.site', 'mystrikingly.com', 'yolasite.com', 's3.amazonaws.com',
  'amplifyapp.com', 'ipfs.io', 'dweb.link', 'cloudflare-ipfs.com', 'ngrok.io', 'ngrok-free.app', 'ngrok.app',
  'i.imgur.com', 'imgur.com', 'ibb.co', 'i.ibb.co', 'postimg.cc', 'dropboxusercontent.com', 'qrco.de',
  'notion.site', 'canva.site', 'typedream.app', 'surge.sh', 'tiiny.site', 'w3s.link', 'nftstorage.link',
  'mypinata.cloud', 'fleek.co', 'on.fleek.co', '4everland.link', 'codepen.io', 'jsfiddle.net',
];

/** Formularios online: sirven para recoger contraseñas sin montar ninguna web. */
export const FORM_SERVICES: [host: string, path: RegExp][] = [
  ['docs.google.com', /^\/forms\//i],
  ['forms.gle', /./],
  ['forms.office.com', /./],
  ['forms.microsoft.com', /./],
  ['typeform.com', /./],
  ['jotform.com', /./],
  ['form.jotform.com', /./],
  ['formstack.com', /./],
  ['wufoo.com', /./],
  ['123formbuilder.com', /./],
  ['zfrmz.com', /./],
  ['forms.zohopublic.com', /./],
  ['formsite.com', /./],
  ['surveymonkey.com', /^\/r\//i],
];

/** Hosts de mensajería a los que te desvían para seguir la estafa fuera del correo. */
export const OFF_CHANNEL_HOSTS = ['wa.me', 'api.whatsapp.com', 'chat.whatsapp.com', 't.me', 'telegram.me', 'telegram.dog', 'signal.me'];
