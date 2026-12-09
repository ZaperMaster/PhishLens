const pad = (n: number) => String(n).padStart(2, '0');

/** Nombre de archivo para descargar el informe, con la hora local: phishlens-informe-20241204-0341.json */
export function reportFilename(generatedAt: string, extension: 'json' | 'html'): string {
  const d = new Date(generatedAt);
  const stamp = Number.isNaN(d.getTime())
    ? 'sin-fecha'
    : `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}`;
  return `phishlens-informe-${stamp}.${extension}`;
}
