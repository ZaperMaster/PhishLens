/**
 * Informe en un único archivo HTML autónomo (sin scripts ni recursos externos).
 * Todo dato que viene del correo se escapa con escapeHtml, y el propio archivo
 * lleva una CSP que impide ejecutar scripts o cargar nada de la red.
 */
import type { Report, ReportFinding } from '../analyzers';
import { formatDuration } from '../analyzers/route';
import type { Address } from '../parser';
import { AUTH_NAMES, KIND_ICON, LINK_SOURCE, VERDICT_INFO } from '../ui/labels';

const ESCAPES: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

export function escapeHtml(value: unknown): string {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ESCAPES[c]!);
}

export const EXPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";

const MAX = 2000;
const cut = (s: string) => (s.length > MAX ? `${s.slice(0, MAX)}…` : s);
/** Texto escapado (y recortado). Es la única vía por la que entran datos del correo. */
const t = (value: unknown) => escapeHtml(cut(String(value ?? '')));

const addr = (a: Address | null) => (a ? (a.name ? `${a.name} <${a.address}>` : a.address) : '—');

function findingsHtml(findings: ReportFinding[]): string {
  if (!findings.length) return '';
  const unique = [...new Map(findings.map((f) => [`${f.kind}|${f.message}`, f])).values()];
  const order = { risk: 0, info: 1, ok: 2 };
  unique.sort((a, b) => order[a.kind] - order[b.kind] || b.weight - a.weight);
  return `<ul class="findings">${unique
    .map((f) => `<li class="${f.kind}">${KIND_ICON[f.kind]} ${t(f.message)}${f.kind === 'risk' ? ` <b>(+${f.weight})</b>` : ''}</li>`)
    .join('')}</ul>`;
}

function table(head: string[], rows: string[][]): string {
  if (!rows.length) return '<p class="muted">Nada que mostrar.</p>';
  return `<table><thead><tr>${head.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows
    .map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join('')}</tr>`)
    .join('')}</tbody></table>`;
}

const STYLE = `
*{box-sizing:border-box}body{margin:0 auto;max-width:960px;padding:24px;font:15px/1.5 system-ui,'Segoe UI',Roboto,Arial,sans-serif;color:#172033;background:#fff}
h1{font-size:22px;margin:0 0 4px}h2{font-size:18px;margin:28px 0 10px;border-bottom:2px solid #d9dfea;padding-bottom:4px}
.muted{color:#5b6477}.small{font-size:13px}code,.mono{font-family:ui-monospace,Consolas,monospace;font-size:13px;word-break:break-all}
.verdict{border:3px solid;border-radius:12px;padding:16px 20px;margin:16px 0}.legit{border-color:#13804b}.suspicious{border-color:#9a6200}.phishing{border-color:#c0262d}
.verdict h2{border:0;margin:0;font-size:24px}.bar{height:10px;background:#eef1f7;border-radius:5px;max-width:320px;overflow:hidden}.bar span{display:block;height:100%}
.legit .bar span{background:#13804b}.suspicious .bar span{background:#d99700}.phishing .bar span{background:#c0262d}
table{width:100%;border-collapse:collapse;margin:8px 0}th,td{text-align:left;vertical-align:top;padding:6px 8px;border-bottom:1px solid #d9dfea;overflow-wrap:anywhere}th{color:#5b6477;font-weight:600}
ul.findings{list-style:none;padding:0}ul.findings li{padding:5px 10px;margin:4px 0;border-radius:6px;overflow-wrap:anywhere}
li.risk{background:#fde7e8}li.info{background:#e7edfa}li.ok{background:#e3f6ec}
dl{display:grid;grid-template-columns:max-content 1fr;gap:2px 16px}dt{color:#5b6477}dd{margin:0;overflow-wrap:anywhere}
footer{margin-top:32px;border-top:1px solid #d9dfea;padding-top:12px}
@media print{body{padding:0}h2{break-after:avoid}tr,li{break-inside:avoid}}
`;

export function reportToHtml(report: Report): string {
  const { score, verdict, reasons } = report.score;
  const info = VERDICT_INFO[verdict];
  const s = report.sections;
  const byAnalyzer = (id: ReportFinding['analyzer']) => report.findings.filter((f) => f.analyzer === id);
  const generated = new Date(report.generatedAt).toLocaleString('es-ES');

  const summary = `<dl>${(
    [
      ['Asunto', report.summary.subject],
      ['De', report.summary.from],
      ['Para', report.summary.to],
      ['Fecha', report.summary.date],
      ['Message-ID', report.summary.messageId],
    ] as const
  )
    .map(([k, v]) => `<dt>${k}</dt><dd>${t(v || '—')}</dd>`)
    .join('')}</dl>`;

  const reasonsHtml = reasons.length
    ? `<ul class="findings">${reasons
        .map((r) => `<li class="risk"><b>+${r.weight}</b> ${t(r.label)}<ul>${r.details.map((d) => `<li>${t(d)}</li>`).join('')}</ul></li>`)
        .join('')}</ul>`
    : '<p class="muted">Ninguna regla de riesgo se ha activado.</p>';

  const auth = s.auth.data;
  const authHtml = table(
    ['Mecanismo', 'Resultado', 'Dominio', 'Qué significa'],
    [auth.spf, auth.dkim, auth.dmarc].map((c) => [
      `<b>${AUTH_NAMES[c.mechanism]}</b>`,
      t(c.result ?? 'sin dato'),
      `<code>${t(c.domain ?? '—')}</code>`,
      t(c.explanation),
    ]),
  );

  const sender = s.sender.data;
  const senderRows: string[][] = [
    ['From', `<code>${t(addr(sender.from))}</code>`],
    ['Reply-To', `<code>${t(sender.replyTo.length ? sender.replyTo.map(addr).join(', ') : '—')}</code>`],
    ['Return-Path', `<code>${t(addr(sender.returnPath))}</code>`],
  ];
  if (sender.fromDomainUnicode && sender.fromDomainUnicode !== sender.from?.domain) {
    senderRows.push(['Dominio visible', `<code>${t(sender.fromDomainUnicode)}</code>`]);
  }
  senderRows.push(['Correo gratuito', sender.isFreeProvider ? 'Sí' : 'No']);

  const content = s.content.data;
  const contentRows: string[][] = [
    ['Asunto «limpio»', t(content.cleanSubject || '—')],
    ['Caracteres invisibles', String(content.invisibleChars)],
    ['Letras decorativas', String(content.decorativeChars)],
  ];
  if (content.hiddenTextChars) contentRows.push(['Texto oculto', `${content.hiddenTextChars} caracteres`]);
  for (const g of content.keywords) contentRows.push([t(g.category), g.words.map((w) => `<code>${t(w)}</code>`).join(' ')]);
  if (content.spamHeaders.length) contentRows.push(['Filtro antispam', `<code>${t(content.spamHeaders.join(' · '))}</code>`]);

  const route = s.route.data;
  const routeHtml = table(
    ['#', 'Fecha', 'Retraso', 'De', 'A', 'Protocolo'],
    route.hops.map((h, i) => [
      String(i + 1),
      h.timestamp === null ? '—' : t(new Date(h.timestamp).toLocaleString('es-ES')),
      h.delaySeconds === null || i === 0 ? '—' : t(formatDuration(h.delaySeconds)),
      `<code>${t(h.from ?? '?')}${h.fromIp ? ` [${t(h.fromIp)}]` : ''}</code>`,
      `<code>${t(h.by ?? '?')}</code>`,
      t(h.protocol ?? '—'),
    ]),
  );

  const links = s.links.data;
  const linksHtml = table(
    ['Destino real (no se abre)', 'Texto visible', 'Origen', 'Problemas'],
    links.links.map((l) => [
      `<code>${t(l.href)}</code>${l.hostUnicode && l.hostUnicode !== l.host ? `<br><span class="small">Se ve como <code>${t(l.hostUnicode)}</code></span>` : ''}${l.finalUrl ? `<br><span class="small">Destino final <code>${t(l.finalUrl)}</code></span>` : ''}`,
      t(l.text || '—'),
      LINK_SOURCE[l.source],
      l.issues.length ? l.issues.map((i) => `⚠️ ${t(i.message)}`).join('<br>') : '—',
    ]),
  );

  const attachmentsHtml = table(
    ['Nombre', 'Tipo declarado / real', 'Tamaño', 'SHA-256', 'Problemas'],
    s.attachments.data.attachments.map((a) => [
      `<b>${t(a.filename || '(sin nombre)')}</b>`,
      `<code>${t(a.contentType || '—')}</code> / <code>${t(a.detectedType ?? 'no reconocido')}</code>`,
      `${a.size} B`,
      `<span class="mono">${t(a.sha256)}</span>`,
      a.issues.length ? a.issues.map((i) => `⚠️ ${t(i.message)}`).join('<br>') : '—',
    ]),
  );

  const iocs = report.iocs;
  const iocRows: [string, string[]][] = [
    ['Dominios', iocs.domains],
    ['IP', iocs.ips],
    ['Direcciones de correo', iocs.emails],
    ['URL (no las abras)', iocs.urls],
    ['SHA-256 de adjuntos', iocs.sha256],
  ];
  const iocsHtml = table(
    ['Tipo', 'Valores'],
    iocRows.filter(([, v]) => v.length).map(([k, v]) => [k, v.map((x) => `<code>${t(x)}</code>`).join('<br>')]),
  );

  const warnings = report.warnings.length
    ? `<h2>Avisos al leer el correo</h2><ul>${report.warnings.map((w) => `<li>${t(w)}</li>`).join('')}</ul>`
    : '';

  return `<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${EXPORT_CSP}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Informe PhishLens · ${t(report.summary.subject || 'correo sin asunto')}</title>
<style>${STYLE}</style>
</head>
<body>
<h1>Informe de PhishLens</h1>
<p class="muted small">Generado el ${t(generated)}. Análisis estático hecho en el navegador: no se abrieron enlaces ni adjuntos.</p>
<section class="verdict ${verdict}">
<h2>${info.emoji} ${info.title}</h2>
<p><b>Riesgo ${score}/100</b></p>
<div class="bar"><span style="width:${score}%"></span></div>
<p>${info.text}</p>
${summary}
</section>
<h2>Por qué</h2>
${reasonsHtml}
${warnings}
<h2>${t(s.auth.title)}</h2>
${authHtml}
${findingsHtml(byAnalyzer('auth'))}
<h2>${t(s.sender.title)}</h2>
${table(['Campo', 'Valor'], senderRows)}
${findingsHtml(byAnalyzer('sender'))}
<h2>${t(s.content.title)}</h2>
${table(['Señal', 'Valor'], contentRows)}
${findingsHtml(byAnalyzer('content'))}
<h2>${t(s.route.title)}</h2>
<p class="muted small">Del primer servidor (origen) al último (buzón)${route.totalSeconds !== null ? ` · tiempo total ${t(formatDuration(route.totalSeconds))}` : ''}.</p>
${routeHtml}
${findingsHtml(byAnalyzer('route'))}
<h2>${t(s.links.title)}</h2>
<p class="muted small">${links.links.length} enlace(s) · ${links.remoteImages} imagen(es) remota(s) · ${links.forms} formulario(s)${links.truncated ? ' · lista recortada' : ''}</p>
${linksHtml}
${findingsHtml(byAnalyzer('links'))}
<h2>${t(s.attachments.title)}</h2>
${attachmentsHtml}
${findingsHtml(byAnalyzer('attachments'))}
<h2>Indicadores (IOC)</h2>
${iocsHtml}
<footer class="muted small">PhishLens · https://zapermaster.github.io/PhishLens/ · Es una ayuda, no una garantía: ante la duda, contacta con la empresa por un canal que ya conozcas.</footer>
</body>
</html>
`;
}
