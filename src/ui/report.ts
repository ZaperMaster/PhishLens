/**
 * Render del informe. Todo lo que viene del correo se pinta como texto
 * (textContent) y los enlaces se muestran como código, nunca como <a>.
 */
import type { AnalyzerId, Report, ReportFinding } from '../analyzers';
import type { AttachmentInfo } from '../analyzers/attachments';
import type { AuthCheck } from '../analyzers/auth';
import { iocsToText, type Iocs } from '../analyzers/iocs';
import type { LinkInfo } from '../analyzers/links';
import { formatDuration } from '../analyzers/route';
import type { Address, ParsedEmail } from '../parser';
import { THRESHOLDS } from '../scoring/score';
import { htmlToText } from '../utils/html';
import { el, formatBytes, truncate } from './dom';
import { AUTH_NAMES, KIND_ICON, LINK_SOURCE, VERDICT_INFO } from './labels';

const MAX_BODY_CHARS = 20_000;
const MAX_TEXT = 300;


/* ---------- Piezas comunes ---------- */

function card(title: string, ...children: (Node | null | false)[]): HTMLElement {
  return el('section', 'card', el('h2', { text: title }), ...children);
}

function findingsList(findings: ReportFinding[]): HTMLElement | null {
  if (findings.length === 0) return null;
  const order = { risk: 0, info: 1, ok: 2 };
  // Varios enlaces pueden dar el mismo aviso: se muestra una sola vez
  const unique = [...new Map(findings.map((f) => [`${f.kind}|${f.message}`, f])).values()];
  const sorted = unique.sort((a, b) => order[a.kind] - order[b.kind] || b.weight - a.weight);
  return el(
    'ul',
    'findings',
    ...sorted.map((f) =>
      el(
        'li',
        `finding finding--${f.kind}`,
        el('span', { class: 'finding__icon', text: KIND_ICON[f.kind], attrs: { 'aria-hidden': 'true' } }),
        el('span', { text: truncate(f.message, 600) }),
        f.kind === 'risk' ? el('span', { class: 'visually-hidden', text: ` (+${f.weight} puntos de riesgo)` }) : null,
      ),
    ),
  );
}

function chip(text: string, tone: 'ok' | 'warn' | 'risk' | 'info' | 'neutral'): HTMLElement {
  return el('span', { class: tone === 'neutral' ? 'chip' : `chip chip--${tone}`, text });
}

function code(text: string): HTMLElement {
  return el('code', { class: 'mono', text: truncate(text, 2000) });
}

function formatAddress(a: Address | null): string {
  if (!a) return '—';
  return a.name ? `${a.name} <${a.address}>` : a.address;
}

function kv(rows: [string, Node | string][]): HTMLElement {
  const dl = el('dl', 'kv');
  for (const [key, value] of rows) dl.append(el('dt', { text: key }), el('dd', {}, value));
  return dl;
}

/* ---------- Veredicto ---------- */

function renderVerdict(report: Report): HTMLElement {
  const { score, verdict, reasons } = report.score;
  const info = VERDICT_INFO[verdict];
  const light = el(
    'div',
    { class: 'light', attrs: { 'aria-hidden': 'true' } },
    ...(['phishing', 'suspicious', 'legit'] as const).map((v) =>
      el('span', `light__lamp light__lamp--${v}${v === verdict ? ' light__lamp--on' : ''}`),
    ),
  );

  const summary = el('dl', 'summary');
  const s = report.summary;
  for (const [label, value] of [
    ['Asunto', s.subject],
    ['De', s.from],
    ['Para', s.to],
    ['Fecha', s.date],
  ] as const) {
    summary.append(el('dt', { text: label }), el('dd', { text: truncate(value || '—', MAX_TEXT) }));
  }

  const reasonList =
    reasons.length === 0
      ? el('p', { class: 'muted', text: 'Ninguna regla de riesgo se ha activado.' })
      : el(
          'ul',
          'reasons',
          ...reasons.map((r) =>
            el(
              'li',
              {},
              el(
                'details',
                {},
                el('summary', {}, el('span', { class: 'weight', text: `+${r.weight}` }), r.label),
                el('ul', {}, ...r.details.map((d) => el('li', { text: truncate(d, 600) }))),
              ),
            ),
          ),
        );

  return el(
    'section',
    { class: `card verdict verdict--${verdict}`, attrs: { 'aria-labelledby': 'verdict-title' } },
    light,
    el(
      'div',
      {},
      el('h2', { class: 'verdict__title', text: `${info.emoji} ${info.title}`, attrs: { id: 'verdict-title' } }),
      el(
        'div',
        'score',
        el('span', { class: 'score__value', text: `Riesgo ${score}/100` }),
        el('meter', {
          attrs: {
            min: '0',
            max: '100',
            // El color de la barra sigue al veredicto: el umbral exacto ya cuenta como zona alta
            low: String(THRESHOLDS.suspicious - 0.5),
            high: String(THRESHOLDS.phishing - 0.5),
            optimum: '0',
            value: String(score),
            'aria-label': `Puntuación de riesgo: ${score} de 100`,
          },
        }),
      ),
      el('p', { text: info.text }),
      summary,
      el('h3', { text: reasons.length ? 'Por qué' : 'Motivos' }),
      reasonList,
    ),
  );
}

/* ---------- Secciones ---------- */

function authTone(result: string | null): 'ok' | 'warn' | 'risk' | 'neutral' {
  if (result === 'pass') return 'ok';
  if (result === 'fail' || result === 'permerror') return 'risk';
  if (result === 'softfail' || result === 'none' || result === null) return 'warn';
  return 'neutral';
}

function renderAuthRow(check: AuthCheck): HTMLElement {
  return el(
    'div',
    'auth__row',
    el('span', { class: 'auth__name', text: AUTH_NAMES[check.mechanism] }),
    el(
      'div',
      {},
      chip(check.result ?? 'sin dato', authTone(check.result)),
      check.domain ? el('span', { class: 'muted small', text: ` · ${check.domain}` }) : null,
      el('p', { text: check.explanation }),
    ),
  );
}

function renderAuth(report: Report, findings: ReportFinding[]): HTMLElement {
  const { data, title } = report.sections.auth;
  return card(
    title,
    el('div', 'auth', renderAuthRow(data.spf), renderAuthRow(data.dkim), renderAuthRow(data.dmarc)),
    data.authServer
      ? el('p', { class: 'muted small', text: `Resultados escritos por el servidor ${data.authServer}.` })
      : null,
    findingsList(findings),
  );
}

function renderSender(report: Report, findings: ReportFinding[]): HTMLElement {
  const { data, title } = report.sections.sender;
  const fromDomain = data.from?.domain ?? '';
  const rows: [string, Node | string][] = [
    ['From', code(formatAddress(data.from))],
    ['Reply-To', data.replyTo.length ? code(data.replyTo.map(formatAddress).join(', ')) : '—'],
    ['Return-Path', code(formatAddress(data.returnPath))],
  ];
  if (data.fromDomainUnicode && data.fromDomainUnicode !== fromDomain) {
    rows.push(['Dominio visible', code(data.fromDomainUnicode)]);
  }
  rows.push(['Proveedor', data.isFreeProvider ? chip('correo gratuito', 'warn') : '—']);
  if (data.brandsInName.length) rows.push(['Marcas en el nombre', data.brandsInName.join(', ')]);
  return card(title, kv(rows), findingsList(findings));
}

function renderContent(report: Report, findings: ReportFinding[]): HTMLElement {
  const { data, title } = report.sections.content;
  const rows: [string, Node | string][] = [['Asunto «limpio»', data.cleanSubject || '—']];
  rows.push(['Caracteres invisibles', data.invisibleChars ? chip(String(data.invisibleChars), 'risk') : '0']);
  rows.push(['Letras decorativas', data.decorativeChars ? chip(String(data.decorativeChars), 'risk') : '0']);
  if (data.hiddenTextChars) rows.push(['Texto oculto', `${data.hiddenTextChars} caracteres`]);
  for (const group of data.keywords) {
    const box = el('span', { class: 'chips' });
    for (const w of group.words.slice(0, 8)) box.append(chip(w, 'warn'));
    rows.push([group.category, box]);
  }
  if (data.spamHeaders.length) rows.push(['Filtro antispam', code(data.spamHeaders.join(' · '))]);
  return card(title, kv(rows), findingsList(findings));
}

function renderRoute(report: Report, findings: ReportFinding[]): HTMLElement {
  const { data, title } = report.sections.route;
  if (data.hops.length === 0) {
    return card(title, el('p', { class: 'muted', text: 'El correo no tiene cabeceras Received.' }), findingsList(findings));
  }
  const timeline = el(
    'ol',
    'timeline',
    ...data.hops.map((hop, i) => {
      const date = hop.timestamp === null ? 'fecha ilegible' : new Date(hop.timestamp).toLocaleString('es-ES');
      return el(
        'li',
        'timeline__hop',
        el('span', { class: 'timeline__dot', attrs: { 'aria-hidden': 'true' } }),
        el(
          'div',
          'timeline__head',
          el('strong', { text: `Salto ${i + 1}` }),
          el('span', { class: 'muted small', text: date }),
          hop.delaySeconds !== null && i > 0
            ? chip(`+${formatDuration(hop.delaySeconds)}`, hop.delaySeconds >= 3600 ? 'warn' : 'neutral')
            : null,
          hop.protocol ? chip(hop.protocol, 'info') : null,
        ),
        el(
          'p',
          'timeline__servers',
          el('span', { class: 'muted', text: 'De ' }),
          code(hop.from ?? 'desconocido'),
          hop.fromIp ? el('span', {}, ' ', code(`[${hop.fromIp}]`)) : null,
          el('span', { class: 'muted', text: ' a ' }),
          code(hop.by ?? 'desconocido'),
        ),
      );
    }),
  );
  const total =
    data.totalSeconds !== null
      ? el('p', { class: 'muted small', text: `Tiempo total de entrega: ${formatDuration(data.totalSeconds)}.` })
      : null;
  return card(title, el('p', { class: 'muted small', text: 'Del primer servidor (origen) al último (tu buzón).' }), timeline, total, findingsList(findings));
}

function renderLink(link: LinkInfo): HTMLElement {
  const risky = link.issues.length > 0;
  const sourceLabel = LINK_SOURCE[link.source];
  return el(
    'li',
    risky ? 'link link--risk' : 'link',
    el('div', 'link__row', el('span', { class: 'link__label', text: 'Destino real' }), code(link.href)),
    link.text ? el('div', 'link__row', el('span', { class: 'link__label', text: 'Texto visible' }), el('span', { text: truncate(link.text, MAX_TEXT) })) : null,
    link.hostUnicode && link.hostUnicode !== link.host
      ? el('div', 'link__row', el('span', { class: 'link__label', text: 'Se ve como' }), code(link.hostUnicode))
      : null,
    link.finalUrl
      ? el('div', 'link__row', el('span', { class: 'link__label', text: 'Destino final' }), code(link.finalUrl))
      : null,
    el('div', 'link__row', el('span', { class: 'link__label', text: 'Origen' }), el('span', {}, chip(sourceLabel, 'neutral'))),
    risky
      ? el('ul', 'link__issues', ...link.issues.map((i) => el('li', { text: `⚠️ ${i.message}` })))
      : null,
  );
}

function renderLinks(report: Report, findings: ReportFinding[]): HTMLElement {
  const { data, title } = report.sections.links;
  const note = el('p', {
    class: 'muted small',
    text: 'Los enlaces se muestran como texto y no se abren nunca. Revisa el destino real, no el texto visible.',
  });
  const list =
    data.links.length === 0
      ? el('p', { class: 'muted', text: 'El correo no contiene enlaces.' })
      : el('ul', 'links', ...[...data.links].sort((a, b) => b.issues.length - a.issues.length).map(renderLink));
  const extra = el(
    'p',
    'muted small',
    `${data.links.length} enlace(s)`,
    data.truncated ? ' (se han analizado solo los primeros)' : '',
    ` · ${data.remoteImages} imagen(es) remota(s) bloqueada(s) · ${data.forms} formulario(s)`,
  );
  return card(title, note, list, extra, findingsList(findings));
}

function copyButton(value: string, label = 'Copiar el SHA-256'): HTMLButtonElement {
  const button = el('button', {
    class: 'btn btn--ghost btn--small',
    text: 'Copiar',
    attrs: { type: 'button', 'aria-label': label },
  });
  button.addEventListener('click', () => {
    navigator.clipboard.writeText(value).then(
      () => (button.textContent = 'Copiado'),
      () => (button.textContent = 'No se pudo copiar'),
    );
    setTimeout(() => (button.textContent = 'Copiar'), 2000);
  });
  return button;
}

function renderAttachment(a: AttachmentInfo): HTMLElement {
  const risky = a.issues.length > 0;
  const rows: [string, Node | string][] = [
    ['Tipo declarado', code(a.contentType || '—')],
    ['Tipo real', a.detectedType ? code(a.detectedType) : 'no reconocido'],
    ['Tamaño', formatBytes(a.size)],
    ['SHA-256', el('span', 'hash', code(a.sha256), copyButton(a.sha256))],
  ];
  if (a.archiveEntries.length) rows.push(['Contenido', code(a.archiveEntries.slice(0, 50).join('\n'))]);
  return el(
    'div',
    risky ? 'attachment attachment--risk' : 'attachment',
    el('p', { class: 'attachment__name', text: `📎 ${truncate(a.filename || '(sin nombre)', MAX_TEXT)}` }),
    kv(rows),
    risky ? el('ul', 'link__issues', ...a.issues.map((i) => el('li', { text: `⚠️ ${i.message}` }))) : null,
  );
}

function renderAttachments(report: Report, findings: ReportFinding[]): HTMLElement {
  const { data, title } = report.sections.attachments;
  const body =
    data.attachments.length === 0
      ? el('p', { class: 'muted', text: 'El correo no tiene adjuntos.' })
      : el('div', 'attachment-list', ...data.attachments.map(renderAttachment));
  const note = el('p', {
    class: 'muted small',
    text: 'Los adjuntos no se abren ni se ejecutan. Puedes buscar el SHA-256 en un servicio de reputación si lo necesitas.',
  });
  return card(title, note, body, findingsList(findings));
}

function renderBody(email: ParsedEmail): HTMLElement | null {
  const text = email.textBodies.join('\n\n').trim() || email.htmlBodies.map(htmlToText).join('\n\n').trim();
  if (!text) return null;
  return el(
    'section',
    'card',
    el(
      'details',
      {},
      el('summary', { text: 'Ver el texto del correo (sin formato, sin imágenes y sin enlaces activos)' }),
      el('pre', { class: 'body-text', text: truncate(text, MAX_BODY_CHARS) }),
    ),
  );
}

/* ---------- Indicadores (IOC) ---------- */

const HEX64 = /^[0-9a-f]{64}$/i;
const DOMAIN = /^[a-z0-9.-]+\.[a-z0-9-]{2,}$/i;

/** Enlaces de consulta manual. Solo dominios, IP y hashes: nunca URL completas, que pueden llevar tu dirección. */
export function lookupLinks(kind: 'domain' | 'ip' | 'sha256', value: string): { name: string; url: string }[] {
  const v = encodeURIComponent(value);
  if (kind === 'sha256') return HEX64.test(value) ? [{ name: 'VirusTotal', url: `https://www.virustotal.com/gui/file/${v}` }] : [];
  if (kind === 'ip') {
    return [
      { name: 'VirusTotal', url: `https://www.virustotal.com/gui/ip-address/${v}` },
      { name: 'AbuseIPDB', url: `https://www.abuseipdb.com/check/${v}` },
    ];
  }
  if (!DOMAIN.test(value)) return [];
  return [
    { name: 'VirusTotal', url: `https://www.virustotal.com/gui/domain/${v}` },
    { name: 'urlscan', url: `https://urlscan.io/domain/${v}` },
  ];
}

function iocGroup(title: string, values: string[], kind?: 'domain' | 'ip' | 'sha256'): HTMLElement | null {
  if (values.length === 0) return null;
  return el(
    'div',
    'ioc-group',
    el('h3', {}, `${title} (${values.length}) `, copyButton(values.join('\n'), `Copiar ${title.toLowerCase()}`)),
    el(
      'ul',
      'ioc-list',
      ...values.map((v) =>
        el(
          'li',
          {},
          code(v),
          ...(kind
            ? lookupLinks(kind, v).map((l) =>
                el('a', {
                  class: 'ioc-lookup',
                  text: l.name,
                  attrs: { href: l.url, target: '_blank', rel: 'noopener noreferrer', title: `Buscar ${v} en ${l.name}` },
                }),
              )
            : []),
        ),
      ),
    ),
  );
}

function renderIocs(iocs: Iocs): HTMLElement {
  const total = iocs.emails.length + iocs.domains.length + iocs.ips.length + iocs.urls.length + iocs.sha256.length;
  if (total === 0) return card('Indicadores (IOC)', el('p', { class: 'muted', text: 'No hay indicadores que extraer.' }));
  return card(
    'Indicadores (IOC)',
    el('p', 'muted small', 'Datos del correo para bloquearlos o buscarlos en otras herramientas. ', copyButton(iocsToText(iocs), 'Copiar todos los indicadores')),
    el('p', {
      class: 'muted small',
      text: 'Los botones de VirusTotal, urlscan y AbuseIPDB abren su web y le envían ese valor (solo dominios, IP y hashes, nunca URL completas). Nada se consulta si no pulsas.',
    }),
    iocGroup('Dominios', iocs.domains, 'domain'),
    iocGroup('IP', iocs.ips, 'ip'),
    iocGroup('Direcciones de correo', iocs.emails),
    iocGroup('URL (no las abras)', iocs.urls),
    iocGroup('SHA-256 de adjuntos', iocs.sha256, 'sha256'),
  );
}

const RENDERERS: Record<AnalyzerId, (r: Report, f: ReportFinding[]) => HTMLElement> = {
  auth: renderAuth,
  sender: renderSender,
  content: renderContent,
  route: renderRoute,
  links: renderLinks,
  attachments: renderAttachments,
};

/** Construye el informe completo. `toolbar` (opcional) se coloca arriba, p. ej. botones de exportar. */
export function renderReport(report: Report, email: ParsedEmail, toolbar?: HTMLElement): DocumentFragment {
  const fragment = document.createDocumentFragment();
  if (toolbar) fragment.append(toolbar);
  fragment.append(renderVerdict(report));
  if (report.warnings.length) {
    fragment.append(
      el(
        'section',
        'card warnings',
        el('h2', { text: 'Avisos al leer el correo' }),
        el('ul', {}, ...report.warnings.map((w) => el('li', { text: w }))),
      ),
    );
  }
  for (const id of Object.keys(RENDERERS) as AnalyzerId[]) {
    fragment.append(RENDERERS[id](report, report.findings.filter((f) => f.analyzer === id)));
  }
  fragment.append(renderIocs(report.iocs));
  const body = renderBody(email);
  if (body) fragment.append(body);
  return fragment;
}
