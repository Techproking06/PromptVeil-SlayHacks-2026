/*
 * Browser wrapper around the shared PromptVeil core (hackathon addition).
 *
 * Loads the same classic scripts the guards use and exposes one function for
 * the playground: evaluate a payload with the deterministic policy. No network,
 * no model — this is the enforcement path, not the advisory one.
 */
import '../../../products/agent-guard/core/src/config.js'
import '../../../products/agent-guard/core/src/detector.js'
import '../../../products/agent-guard/core/src/threat.js'
import '../../../products/agent-guard/core/src/policy.js'

const pv = globalThis.PromptVeil

if (!pv || !pv.config || !pv.detector || !pv.threat || !pv.policy) {
  throw new Error('PromptVeil shared core failed to initialise')
}

export const PLAYGROUND_SURFACE = 'agent.context'

/** Same policy the server enforces: redact secrets, block hidden instructions. */
export function createPlaygroundConfig() {
  return pv.config.normalize({
    failClosed: true,
    policy: {
      sensitiveAction: 'redact',
      minSeverity: 'low',
      threatAction: 'block',
      threatMinSeverity: 'high',
    },
  })
}

/**
 * Run the shared detector, threat scanner and policy on a text payload.
 * Instruction threats are only scanned when `trust` is not 'trusted'.
 */
export function evaluatePayload(text, trust) {
  const body = String(text ?? '')
  const normalizedTrust = trust === 'trusted' ? 'trusted' : 'untrusted'
  const cfg = createPlaygroundConfig()
  const decision = pv.policy.decideContent({
    text: body,
    trust: normalizedTrust,
    surface: PLAYGROUND_SURFACE,
    config: cfg,
  })

  const rules = pv.detector.summarize(decision.hits || []).map((rule) => ({
    ruleId: rule.ruleId,
    label: rule.label,
    severity: rule.severity,
    count: rule.count,
  }))
  const threats = (decision.threats || []).length
    ? pv.threat.summarize(decision.threats).map((item) => ({
        ruleId: item.ruleId,
        label: item.label,
        severity: item.severity,
        explanation: item.explanation || '',
        count: item.count,
      }))
    : []

  let output
  if (decision.action === 'block') {
    output = { mode: 'withheld', text: null }
  } else if (decision.action === 'redact') {
    output = {
      mode: 'sanitized',
      text: (decision.hits || []).length ? pv.detector.redactText(body, decision.hits) : body,
    }
  } else {
    output = { mode: 'unchanged', text: body }
  }

  return {
    decision: {
      action: decision.action,
      reason: decision.reason,
      hardBlock: !!decision.hardBlock,
      rules,
      threats,
    },
    output,
  }
}
