/** Entrada del correo: arrastrar y soltar, selector de archivo y texto pegado. */

export const MAX_FILE_BYTES = 25 * 1024 * 1024;
export const MAX_PASTE_CHARS = 5 * 1024 * 1024;

const ALLOWED_EXTENSIONS = ['.eml', '.txt', '.msg.eml'];
const ALLOWED_TYPES = ['', 'message/rfc822', 'text/plain', 'application/octet-stream'];

export type InputHandler = (content: Uint8Array | string, label: string) => void;
export type ErrorHandler = (message: string) => void;

/** Valida un archivo antes de leerlo. Devuelve un mensaje de error o null. */
export function validateFile(file: { name: string; size: number; type: string }): string | null {
  const name = file.name.toLowerCase();
  if (!ALLOWED_EXTENSIONS.some((ext) => name.endsWith(ext)) || !ALLOWED_TYPES.includes(file.type)) {
    return 'Solo se admiten archivos .eml (correo guardado desde tu cliente de correo).';
  }
  if (file.size === 0) return 'El archivo está vacío.';
  if (file.size > MAX_FILE_BYTES) return 'El archivo supera el límite de 25 MB.';
  return null;
}

/** Valida el texto pegado. Devuelve un mensaje de error o null. */
export function validatePaste(text: string): string | null {
  if (!text.trim()) return 'Pega primero el correo o sus cabeceras.';
  if (text.length > MAX_PASTE_CHARS) return 'El texto es demasiado largo (máximo 5 MB).';
  if (!/^[\w-]+:/m.test(text)) return 'No parece un correo: no se encuentra ninguna cabecera del tipo "Nombre: valor".';
  return null;
}

async function readFile(file: File, onInput: InputHandler, onError: ErrorHandler): Promise<void> {
  const error = validateFile(file);
  if (error) return onError(error);
  try {
    onInput(new Uint8Array(await file.arrayBuffer()), file.name);
  } catch {
    onError('No se ha podido leer el archivo.');
  }
}

export interface InputElements {
  dropZone: HTMLElement;
  fileInput: HTMLInputElement;
  pasteInput: HTMLTextAreaElement;
  pasteButton: HTMLButtonElement;
}

export function initInput(els: InputElements, onInput: InputHandler, onError: ErrorHandler): void {
  els.fileInput.addEventListener('change', () => {
    const file = els.fileInput.files?.[0];
    if (file) void readFile(file, onInput, onError);
    els.fileInput.value = ''; // permite volver a elegir el mismo archivo
  });

  // Evita que el navegador abra el archivo si se suelta fuera de la zona
  for (const type of ['dragover', 'drop'] as const) {
    window.addEventListener(type, (event) => event.preventDefault());
  }

  els.dropZone.addEventListener('dragenter', () => els.dropZone.classList.add('drop-zone--active'));
  els.dropZone.addEventListener('dragover', (event) => {
    event.preventDefault();
    if (event.dataTransfer) event.dataTransfer.dropEffect = 'copy';
  });
  els.dropZone.addEventListener('dragleave', (event) => {
    if (!els.dropZone.contains(event.relatedTarget as Node | null)) els.dropZone.classList.remove('drop-zone--active');
  });
  els.dropZone.addEventListener('drop', (event) => {
    event.preventDefault();
    els.dropZone.classList.remove('drop-zone--active');
    const files = event.dataTransfer?.files;
    if (!files || files.length === 0) return onError('No se ha soltado ningún archivo.');
    if (files.length > 1) return onError('Suelta un solo archivo cada vez.');
    void readFile(files[0]!, onInput, onError);
  });

  els.pasteButton.addEventListener('click', () => {
    const text = els.pasteInput.value;
    const error = validatePaste(text);
    if (error) return onError(error);
    onInput(text, 'el texto pegado');
  });
}
