import type { ParsedEmail } from '../parser/types';
import type { RuleId } from '../scoring/rules';

/** Un hallazgo concreto de un analizador. */
export interface Finding {
  rule: RuleId;
  /** Explicación en lenguaje sencillo, específica de este correo. */
  message: string;
}

export interface AnalyzerOutput<T> {
  findings: Finding[];
  /** Datos de la sección del informe (lo que la interfaz pinta). */
  data: T;
}

/**
 * Contrato de un analizador. Para añadir una comprobación nueva basta con
 * crear un módulo que exporte un Analyzer y registrarlo en analyzers/index.ts.
 */
export interface Analyzer<Id extends string = string, T = unknown> {
  id: Id;
  title: string;
  run(email: ParsedEmail): AnalyzerOutput<T> | Promise<AnalyzerOutput<T>>;
}

export function defineAnalyzer<Id extends string, T>(analyzer: Analyzer<Id, T>): Analyzer<Id, T> {
  return analyzer;
}
