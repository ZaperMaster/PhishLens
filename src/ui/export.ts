/** Botones para exportar el informe. Todo se genera en el navegador, sin red. */
import type { Report } from '../analyzers';
import { reportFilename } from '../export/filename';
import { reportToHtml } from '../export/html';
import { reportToJson } from '../export/json';
import { el } from './dom';

function download(content: string, type: string, filename: string): void {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = el('a', { attrs: { href: url, download: filename } });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Abre todos los <details> del informe al imprimir y los deja como estaban después. */
function initPrintDetails(): void {
  let opened: HTMLDetailsElement[] = [];
  window.addEventListener('beforeprint', () => {
    opened = [...document.querySelectorAll<HTMLDetailsElement>('#report details:not([open])')];
    for (const d of opened) d.open = true;
  });
  window.addEventListener('afterprint', () => {
    for (const d of opened) d.open = false;
    opened = [];
  });
}

let printInitialized = false;

export function exportToolbar(report: Report): HTMLElement {
  if (!printInitialized) {
    initPrintDetails();
    printInitialized = true;
  }
  const button = (text: string, label: string, onClick: () => void) => {
    const b = el('button', { class: 'btn btn--ghost btn--small', text, attrs: { type: 'button', 'aria-label': label } });
    b.addEventListener('click', onClick);
    return b;
  };
  return el(
    'div',
    { class: 'report__toolbar', attrs: { role: 'group', 'aria-label': 'Exportar informe' } },
    button('⬇️ JSON', 'Descargar el informe en JSON', () =>
      download(reportToJson(report), 'application/json', reportFilename(report.generatedAt, 'json')),
    ),
    button('⬇️ HTML', 'Descargar el informe en HTML', () =>
      download(reportToHtml(report), 'text/html', reportFilename(report.generatedAt, 'html')),
    ),
    button('🖨️ Imprimir / PDF', 'Imprimir el informe o guardarlo como PDF', () => window.print()),
  );
}
