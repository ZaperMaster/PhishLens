import { firstAddress, parseAddressList } from '../parser/address';
import { getHeader } from '../parser/headers';
import type { ParsedEmail } from '../parser/types';
import { RULES, type RuleKind } from '../scoring/rules';
import { computeScore, type ScoreResult } from '../scoring/score';
import { attachmentsAnalyzer } from './attachments';
import { authAnalyzer } from './auth';
import { contentAnalyzer } from './content';
import { extractIocs, type Iocs } from './iocs';
import { linksAnalyzer } from './links';
import { routeAnalyzer } from './route';
import { senderAnalyzer } from './sender';
import type { Finding } from './types';

/** Registro de analizadores, en el orden en que aparecen en el informe. */
export const ANALYZERS = [authAnalyzer, senderAnalyzer, contentAnalyzer, routeAnalyzer, linksAnalyzer, attachmentsAnalyzer] as const;

type AnalyzerUnion = (typeof ANALYZERS)[number];
export type AnalyzerId = AnalyzerUnion['id'];
type DataOf<A> = A extends { run(e: ParsedEmail): infer R } ? Awaited<R> extends { data: infer D } ? D : never : never;

export type Sections = { [A in AnalyzerUnion as A['id']]: { title: string; data: DataOf<A> } };

export interface ReportFinding extends Finding {
  analyzer: AnalyzerId;
  kind: RuleKind;
  weight: number;
}

export interface Summary {
  subject: string;
  from: string;
  to: string;
  date: string;
  messageId: string;
}

export interface Report {
  /** Versión del formato del informe (para el JSON exportado). */
  version: 1;
  generatedAt: string;
  summary: Summary;
  score: ScoreResult;
  findings: ReportFinding[];
  sections: Sections;
  /** Indicadores (IOC) para copiar a otras herramientas. */
  iocs: Iocs;
  warnings: string[];
}

function summarize(email: ParsedEmail): Summary {
  const value = (name: string) => getHeader(email.headers, name)?.value ?? '';
  const from = firstAddress(getHeader(email.headers, 'from')?.raw);
  const to = parseAddressList(getHeader(email.headers, 'to')?.raw ?? '');
  return {
    subject: value('subject'),
    from: from ? (from.name ? `${from.name} <${from.address}>` : from.address) : value('from'),
    to: to.length ? to.map((a) => a.address).join(', ') : value('to'),
    date: value('date'),
    messageId: value('message-id'),
  };
}

/** Ejecuta todos los analizadores y calcula el veredicto. */
export async function analyzeEmail(email: ParsedEmail): Promise<Report> {
  const outputs = await Promise.all(
    ANALYZERS.map(async (a) => ({ analyzer: a, output: await (a as { run(e: ParsedEmail): unknown }).run(email) })),
  );
  const sections = {} as Record<string, { title: string; data: unknown }>;
  const findings: ReportFinding[] = [];
  for (const { analyzer, output } of outputs) {
    const { findings: f, data } = output as { findings: Finding[]; data: unknown };
    sections[analyzer.id] = { title: analyzer.title, data };
    for (const finding of f) {
      const rule = RULES[finding.rule];
      findings.push({ ...finding, analyzer: analyzer.id, kind: rule.kind, weight: rule.weight });
    }
  }
  const recipient = firstAddress(getHeader(email.headers, 'to')?.raw)?.address;
  return {
    version: 1,
    generatedAt: new Date().toISOString(),
    summary: summarize(email),
    score: computeScore(findings),
    findings,
    sections: sections as Sections,
    iocs: extractIocs(sections as Sections, recipient),
    warnings: email.warnings,
  };
}
