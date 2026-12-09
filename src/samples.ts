import legit from '../samples/01-legitimo-banco-aurora.eml?raw';
import bankSpoof from '../samples/02-suplantacion-banco.eml?raw';
import homograph from '../samples/03-paquete-homografo.eml?raw';
import invoice from '../samples/04-factura-adjunto-ejecutable.eml?raw';
import prize from '../samples/05-premio-sospechoso.eml?raw';
import type { Verdict } from './scoring/score';

export interface Sample {
  file: string;
  title: string;
  /** Técnica que muestra el ejemplo. */
  technique: string;
  expected: Verdict;
  content: string;
}

/** Correos de ejemplo inventados: empresas, dominios e IP ficticios o reservados para documentación. */
export const SAMPLES: Sample[] = [
  {
    file: '01-legitimo-banco-aurora.eml',
    title: 'Extracto del banco',
    technique: 'Correo legítimo: SPF, DKIM y DMARC correctos',
    expected: 'legit',
    content: legit,
  },
  {
    file: '02-suplantacion-banco.eml',
    title: 'Cuenta bloqueada',
    technique: 'Suplantación de banco, enlace engañoso y formulario',
    expected: 'phishing',
    content: bankSpoof,
  },
  {
    file: '03-paquete-homografo.eml',
    title: 'Paquete retenido',
    technique: 'Dominio homógrafo (cirílico), acortador y adjunto HTML',
    expected: 'phishing',
    content: homograph,
  },
  {
    file: '04-factura-adjunto-ejecutable.eml',
    title: 'Factura vencida',
    technique: 'Gmail haciéndose pasar por empresa y doble extensión .pdf.exe',
    expected: 'phishing',
    content: invoice,
  },
  {
    file: '05-premio-sospechoso.eml',
    title: 'Premio de Navidad',
    technique: 'Sin autenticación, Reply-To ajeno, acortador e IP',
    expected: 'suspicious',
    content: prize,
  },
];
