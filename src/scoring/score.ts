import type { Finding } from '../analyzers/types';
import { RULES, type RuleId } from './rules';

export type Verdict = 'legit' | 'suspicious' | 'phishing';

/** Umbrales del veredicto (riesgo de 0 a 100). */
export const THRESHOLDS = { suspicious: 30, phishing: 60 } as const;

export interface Reason {
  rule: RuleId;
  label: string;
  weight: number;
  /** Detalle de cada hallazgo que ha disparado la regla. */
  details: string[];
}

export interface ScoreResult {
  score: number;
  verdict: Verdict;
  /** Motivos que suman riesgo, de mayor a menor peso. */
  reasons: Reason[];
}

export function verdictFor(score: number): Verdict {
  if (score >= THRESHOLDS.phishing) return 'phishing';
  if (score >= THRESHOLDS.suspicious) return 'suspicious';
  return 'legit';
}

/**
 * Suma el peso de cada regla de riesgo disparada (una vez por regla, aunque
 * haya varios hallazgos) y limita el total a 100.
 */
export function computeScore(findings: Finding[]): ScoreResult {
  const byRule = new Map<RuleId, Reason>();
  for (const f of findings) {
    const rule = RULES[f.rule];
    if (rule.kind !== 'risk') continue;
    const reason = byRule.get(f.rule) ?? { rule: f.rule, label: rule.label, weight: rule.weight, details: [] };
    if (!reason.details.includes(f.message)) reason.details.push(f.message);
    byRule.set(f.rule, reason);
  }
  const reasons = [...byRule.values()].sort((a, b) => b.weight - a.weight);
  const score = Math.min(100, reasons.reduce((sum, r) => sum + r.weight, 0));
  return { score, verdict: verdictFor(score), reasons };
}
