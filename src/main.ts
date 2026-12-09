import { analyzeEmail } from './analyzers';
import { parseEml } from './parser';
import { SAMPLES } from './samples';
import { clear, el } from './ui/dom';
import { exportToolbar } from './ui/export';
import { initInput } from './ui/input';
import { renderReport } from './ui/report';
import { initTheme } from './ui/theme';

function byId<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Falta el elemento #${id}`);
  return node as T;
}

const status = byId<HTMLParagraphElement>('status');
const reportSection = byId<HTMLElement>('report');

function setStatus(message: string, isError = false): void {
  status.textContent = message;
  status.classList.toggle('status--error', isError);
}

let running = 0;

async function analyze(content: Uint8Array | string, label: string): Promise<void> {
  const run = ++running;
  setStatus(`Analizando ${label}…`);
  try {
    const email = parseEml(content);
    const report = await analyzeEmail(email);
    if (run !== running) return; // ya se ha pedido otro análisis
    clear(reportSection);
    reportSection.append(renderReport(report, email, exportToolbar(report)));
    reportSection.hidden = false;
    setStatus(`Análisis de ${label} terminado. Todo se ha hecho en tu navegador.`);
    reportSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (error) {
    console.error(error);
    setStatus('No se ha podido analizar el correo. ¿Es un archivo .eml válido?', true);
  }
}

function showError(message: string): void {
  setStatus(message, true);
}

initTheme(byId<HTMLButtonElement>('theme-toggle'));

initInput(
  {
    dropZone: byId('drop-zone'),
    fileInput: byId<HTMLInputElement>('file-input'),
    pasteInput: byId<HTMLTextAreaElement>('paste-input'),
    pasteButton: byId<HTMLButtonElement>('paste-analyze'),
  },
  (content, label) => void analyze(content, label),
  showError,
);

const samplesGrid = byId('samples');
for (const sample of SAMPLES) {
  const button = el(
    'button',
    { class: 'sample', attrs: { type: 'button' } },
    el('span', { class: 'sample__title', text: sample.title }),
    el('span', { class: 'sample__technique', text: sample.technique }),
  );
  button.addEventListener('click', () => void analyze(sample.content, `«${sample.title}»`));
  samplesGrid.append(button);
}
