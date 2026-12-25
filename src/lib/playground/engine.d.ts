export type PlaygroundTrust = 'trusted' | 'untrusted'
export type PlaygroundAction = 'allow' | 'redact' | 'block'
export type Severity = 'low' | 'medium' | 'high' | 'critical'

export interface SecretRuleSummary {
  ruleId: string
  label: string
  severity: Severity
  count: number
}

export interface ThreatRuleSummary {
  ruleId: string
  label: string
  severity: Severity
  explanation: string
  count: number
}

export interface PlaygroundDecision {
  action: PlaygroundAction
  reason: string
  hardBlock: boolean
  rules: SecretRuleSummary[]
  threats: ThreatRuleSummary[]
}

export interface PlaygroundOutput {
  mode: 'unchanged' | 'sanitized' | 'withheld'
  text: string | null
}

export interface PlaygroundEvaluation {
  decision: PlaygroundDecision
  output: PlaygroundOutput
}

export const PLAYGROUND_SURFACE: string
export function createPlaygroundConfig(): unknown
export function evaluatePayload(text: string, trust: PlaygroundTrust): PlaygroundEvaluation
