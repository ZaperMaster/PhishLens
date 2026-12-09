import { parseReceivedChain, type ReceivedHop } from '../parser/received';
import { defineAnalyzer, type Finding } from './types';

export interface RouteHop extends ReceivedHop {
  /** Segundos desde el salto anterior (null si falta alguna fecha). */
  delaySeconds: number | null;
}

export interface RouteData {
  /** Saltos del más antiguo al más reciente. */
  hops: RouteHop[];
  /** Tiempo total entre el primer y el último salto con fecha. */
  totalSeconds: number | null;
}

/** A partir de este retraso entre saltos se avisa. */
export const LONG_DELAY_SECONDS = 60 * 60;
/** Margen para relojes ligeramente desajustados. */
const CLOCK_TOLERANCE_SECONDS = 5 * 60;

export function formatDuration(seconds: number): string {
  const s = Math.abs(Math.round(seconds));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  return `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h`;
}

export const routeAnalyzer = defineAnalyzer({
  id: 'route',
  title: 'Ruta del correo',
  run(email) {
    const chain = parseReceivedChain(email.headers);
    const findings: Finding[] = [];
    const hops: RouteHop[] = chain.map((hop, i) => {
      const prev = chain[i - 1];
      const delaySeconds =
        prev?.timestamp != null && hop.timestamp != null ? (hop.timestamp - prev.timestamp) / 1000 : null;
      return { ...hop, delaySeconds };
    });

    if (hops.length === 0) {
      findings.push({ rule: 'route.none', message: 'No hay cabeceras Received: no se puede reconstruir la ruta del correo.' });
    }

    hops.forEach((hop, i) => {
      if (hop.delaySeconds === null) return;
      const where = `salto ${i + 1}${hop.by ? ` (${hop.by})` : ''}`;
      if (hop.delaySeconds < -CLOCK_TOLERANCE_SECONDS) {
        findings.push({
          rule: 'route.clock',
          message: `En el ${where} la fecha es ${formatDuration(hop.delaySeconds)} anterior al salto previo. Puede ser un reloj mal configurado o una cabecera Received falsificada.`,
        });
      } else if (hop.delaySeconds > LONG_DELAY_SECONDS) {
        findings.push({
          rule: 'route.delay',
          message: `El ${where} tardó ${formatDuration(hop.delaySeconds)} respecto al anterior.`,
        });
      }
    });

    const dated = hops.filter((h) => h.timestamp !== null);
    const totalSeconds =
      dated.length >= 2 ? (dated[dated.length - 1]!.timestamp! - dated[0]!.timestamp!) / 1000 : null;

    const data: RouteData = { hops, totalSeconds };
    return { findings, data };
  },
});
