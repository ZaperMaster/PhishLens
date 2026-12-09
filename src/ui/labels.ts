/** Textos compartidos por la interfaz y los informes exportados (sin DOM). */
import type { Verdict } from '../scoring/score';

export const VERDICT_INFO: Record<Verdict, { emoji: string; title: string; text: string }> = {
  legit: {
    emoji: '🟢',
    title: 'Parece legítimo',
    text: 'No se han encontrado señales claras de phishing. Aun así, desconfía si te piden datos o pagos urgentes.',
  },
  suspicious: {
    emoji: '🟡',
    title: 'Sospechoso',
    text: 'Hay señales que no encajan. No hagas clic ni abras adjuntos sin comprobarlo por otro canal.',
  },
  phishing: {
    emoji: '🔴',
    title: 'Probable phishing',
    text: 'Varias señales graves apuntan a un engaño. No hagas clic, no respondas y no abras los adjuntos.',
  },
};

export const KIND_ICON = { risk: '⚠️', info: 'ℹ️', ok: '✅' } as const;

export const AUTH_NAMES = { spf: 'SPF', dkim: 'DKIM', dmarc: 'DMARC' } as const;

export const LINK_SOURCE = { html: 'Enlace HTML', texto: 'Texto plano', formulario: 'Formulario', imagen: 'Imagen', adjunto: 'Dentro de un adjunto' } as const;
