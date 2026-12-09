/** Una cabecera del correo ya desplegada (sin saltos de línea). */
export interface Header {
  /** Nombre tal como aparece en el correo (p. ej. "Reply-To"). */
  name: string;
  /** Valor sin decodificar RFC 2047, útil para analizar direcciones. */
  raw: string;
  /** Valor decodificado y con los espacios normalizados, para mostrar. */
  value: string;
}

/** Un adjunto o parte no textual del correo. Nunca se ejecuta ni se renderiza. */
export interface Attachment {
  /** Nombre declarado del archivo; cadena vacía si no tiene. */
  filename: string;
  /** Tipo MIME declarado en Content-Type. */
  contentType: string;
  /** "attachment" o "inline". */
  disposition: string;
  size: number;
  data: Uint8Array;
}

export interface ParsedEmail {
  /** Cabeceras de nivel superior, en el orden original. */
  headers: Header[];
  /** Cuerpos text/plain decodificados. */
  textBodies: string[];
  /** Cuerpos text/html decodificados (solo se analizan, nunca se renderizan). */
  htmlBodies: string[];
  attachments: Attachment[];
  /** Avisos del parser: estructura MIME rota, límites alcanzados, etc. */
  warnings: string[];
}
