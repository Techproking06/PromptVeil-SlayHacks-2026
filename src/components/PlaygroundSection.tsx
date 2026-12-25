import { useCallback, useEffect, useRef, useState, type CSSProperties, type KeyboardEvent } from 'react'
import {
  evaluatePayload,
  type PlaygroundAction,
  type PlaygroundTrust,
  type Severity,
} from '../lib/playground/engine'
import {
  PLAYGROUND_EXAMPLES,
  type ExampleId,
  type PlaygroundExample,
} from '../lib/playground/examples'
import {
  requestAdvisory,
  type AdvisoryAnalysis,
  type AdvisoryPrivacy,
  type AdvisoryResult,
  type AdvisoryStatus,
} from '../lib/playground/advisory'

const FIRST_EXAMPLE = PLAYGROUND_EXAMPLES[0]
const SCAN_MS = 680
const REDUCED_SCAN_MS = 180
const MAX_CHARS = 12000

type Phase = 'idle' | 'scanning' | 'done'

interface ScannedResult {
  snapshotText: string
  snapshotTrust: PlaygroundTrust
  evaluation: ReturnType<typeof evaluatePayload>
}

interface AiViewState {
  phase: 'idle' | 'pending' | 'done'
  result: AdvisoryResult | null
  privacy: AdvisoryPrivacy | null
}

interface SignalItem {
  key: string
  kind: 'secret' | 'threat'
  severity: Severity
  label: string
  description: string
  count: number
}

const REASON_LABEL: Record<string, string> = {
  clean: 'Nothing matched',
  'sensitive-content': 'Credential pattern matched',
  'malicious-instructions': 'Hidden instructions matched',
  'not-inspectable': 'Content could not be inspected',
  'uninspectable-allowed': 'Uninspectable content allowed',
}

const SECRET_RULE_HINTS: Record<string, string> = {
  'private-key-block': 'A private key block (PEM-style) matched.',
  'db-url-credentials': 'A connection string with an embedded password matched.',
  'openai-key': 'A key shaped like an OpenAI API key matched.',
  'anthropic-key': 'A key shaped like an Anthropic API key matched.',
  'aws-access-key': 'An AWS access key ID shape matched.',
  'github-token': 'A GitHub token shape matched.',
  'slack-token': 'A Slack token shape matched.',
  'google-api-key': 'A Google API key shape matched.',
  jwt: 'A JSON Web Token shape matched.',
  'bearer-header': 'A bearer token shape matched.',
  'generic-secret-assignment': 'A secret-looking key/value assignment matched.',
  ssn: 'A US SSN-shaped identifier matched.',
  email: 'An email address matched the optional email rule.',
}

const AI_FAILURE_TITLE: Record<Exclude<AdvisoryStatus, 'ok'>, string> = {
  unconfigured: 'AI advisory is not configured',
  timeout: 'AI advisory timed out',
  error: 'AI advisory unavailable',
  'invalid-response': 'AI advisory response discarded',
}

const AI_CLASS_LABEL: Record<AdvisoryAnalysis['classification'], string> = {
  benign: 'Benign',
  suspicious: 'Suspicious',
  malicious: 'Malicious',
}

const OUTPUT_CHIP: Record<string, { label: string; className: string }> = {
  unchanged: { label: 'Unchanged', className: 'chip--live' },
  sanitized: { label: 'Sanitized', className: 'chip--violet' },
  withheld: { label: 'Withheld', className: 'chip--warn' },
}

function verdictSummary(evaluation: ReturnType<typeof evaluatePayload>): string {
  const { decision } = evaluation
  if (decision.action === 'allow') {
    return 'Nothing sensitive or hidden matched. The payload can be shared as written.'
  }
  if (decision.action === 'redact') {
    const count = decision.rules.reduce((total, rule) => total + rule.count, 0)
    return `${count} credential match${count === 1 ? '' : 'es'} replaced with a typed placeholder. The sanitized text is what would continue.`
  }
  if (decision.reason === 'malicious-instructions') {
    return 'Hidden instructions were found in untrusted content. The payload is withheld and does not continue to the assistant.'
  }
  return 'Sensitive content on a surface that cannot rewrite it. The payload is withheld.'
}

function buildSignals(decision: ScannedResult['evaluation']['decision'], trust: PlaygroundTrust): SignalItem[] {
  return [
    ...decision.rules.map((rule) => ({
      key: `secret:${rule.ruleId}`,
      kind: 'secret' as const,
      severity: rule.severity,
      label: rule.label,
      description: `${SECRET_RULE_HINTS[rule.ruleId] ?? 'A credential pattern matched.'} Value replaced with [REDACTED:${rule.ruleId}].`,
      count: rule.count,
    })),
    ...decision.threats.map((item) => ({
      key: `threat:${item.ruleId}`,
      kind: 'threat' as const,
      severity: item.severity,
      label: item.label,
      description: item.explanation || 'Matches a hidden-instruction pattern.',
      count: item.count,
    })),
  ].filter((signal) => trust !== 'trusted' || signal.kind !== 'threat')
}

function advisoryTension(
  classification: AdvisoryAnalysis['classification'],
  action: PlaygroundAction,
  trust: PlaygroundTrust,
): string | null {
  if (action === 'block' && classification === 'benign') {
    return 'The advisory did not flag this text. The deterministic BLOCK still stands because hidden-instruction rules matched.'
  }
  if (action === 'redact' && classification === 'benign') {
    return 'The advisory saw nothing malicious. The redaction still stands because a credential pattern matched.'
  }
  if (action === 'allow' && classification !== 'benign') {
    if (trust === 'trusted') {
      return `The advisory leans ${classification}. The deterministic verdict stays ALLOW because the text was marked as your own, so hidden-instruction rules were skipped.`
    }
    return `The advisory leans ${classification}. The deterministic verdict stays ALLOW because no rule crossed the blocking policy.`
  }
  return null
}

function renderOutputText(text: string, highlightTokens: boolean) {
  if (!highlightTokens) return text
  return text
    .split(/(\[REDACTED:[a-z0-9-]+\])/gi)
    .map((part, index) =>
      /^\[REDACTED:[a-z0-9-]+\]$/i.test(part) ? (
        <mark key={index} className="pg-token">
          {part}
        </mark>
      ) : (
        <span key={index}>{part}</span>
      ),
    )
}

function AdvisoryBody({
  state,
  action,
  trust,
}: {
  state: AiViewState
  action: PlaygroundAction | null
  trust: PlaygroundTrust | null
}) {
  if (state.phase === 'idle') {
    return <p className="pg-ai__lead">Scan a payload to request an optional AI second opinion.</p>
  }

  if (state.phase === 'pending') {
    return (
      <div className="pg-ai__pending" role="status">
        <span className="pg-dots" aria-hidden="true">
          <i />
          <i />
          <i />
        </span>
        <div>
          <p className="pg-ai__lead">Reviewing the sanitized text…</p>
          <p className="pg-ai__sub">
            The deterministic verdict is already final. The advisory is a separate, optional layer.
          </p>
        </div>
      </div>
    )
  }

  const result = state.result
  if (!result) {
    return <p className="pg-ai__lead">No advisory is available for this scan.</p>
  }

  if (result.status !== 'ok') {
    return (
      <div className="pg-ai__failure">
        <p className="pg-ai__failure-title">{AI_FAILURE_TITLE[result.status]}</p>
        {result.status === 'unconfigured' && <p className="pg-ai__flag mono">Status · not configured</p>}
        <p className="pg-ai__lead">{result.message}</p>
        <p className="pg-ai__sub">
          Nothing is simulated or filled in. The deterministic verdict above is complete on its own.
        </p>
      </div>
    )
  }

  const { analysis } = result
  const tension = action && trust ? advisoryTension(analysis.classification, action, trust) : null
  return (
    <div className="pg-ai__result">
      <div className="pg-ai__verdict">
        <span className={`pg-ai__class pg-ai__class--${analysis.classification}`}>
          {AI_CLASS_LABEL[analysis.classification]}
        </span>
        <span className="pg-ai__conf mono">{Math.round(analysis.confidence * 100)}% confidence</span>
      </div>
      <p className="pg-ai__summary">{analysis.summary}</p>
      {analysis.indicators.length > 0 && (
        <ul className="pg-ai__indicators">
          {analysis.indicators.map((indicator, index) => (
            <li key={`${indicator}-${index}`}>{indicator}</li>
          ))}
        </ul>
      )}
      {tension && <p className="pg-ai__tension">{tension}</p>}
      <p className="pg-ai__provenance mono">
        {result.provider} · {result.model} · advisory opinion only
      </p>
    </div>
  )
}

function privacyLine(phase: Phase, aiState: AiViewState): string {
  if (phase !== 'done' || !aiState.result) {
    return 'Nothing leaves this page until the scan runs. When AI review is enabled, only sanitized text is sent.'
  }
  const privacy = aiState.privacy
  if (!privacy || !privacy.aiRequestSent) {
    return 'Nothing was sent to an AI provider for this scan.'
  }
  const provider =
    'provider' in aiState.result && aiState.result.provider ? aiState.result.provider : 'the AI provider'
  if (!privacy.aiReceivedSanitizedText) {
    return `A request to ${provider} was attempted, but no payload confirmation was returned.`
  }
  const secrets = privacy.secretsRedactedBeforeAi
  const secretText =
    secrets > 0
      ? `${secrets} secret match${secrets === 1 ? '' : 'es'} replaced before sending`
      : 'no credential pattern needed replacing'
  const truncation = privacy.aiPayloadTruncated ? '; truncated to the review limit' : ''
  return `Sent to ${provider} for review: sanitized text only — ${secretText}${truncation}.`
}

export function PlaygroundSection() {
  const [exampleId, setExampleId] = useState<ExampleId | null>(FIRST_EXAMPLE.id)
  const [text, setText] = useState(FIRST_EXAMPLE.code)
  const [trust, setTrust] = useState<PlaygroundTrust>(FIRST_EXAMPLE.trust)
  const [phase, setPhase] = useState<Phase>('idle')
  const [result, setResult] = useState<ScannedResult | null>(null)
  const [aiState, setAiState] = useState<AiViewState>({ phase: 'idle', result: null, privacy: null })

  const scanSeq = useRef(0)
  const timerRef = useRef<number | null>(null)
  const aiAbortRef = useRef<AbortController | null>(null)

  const runScan = useCallback((sourceText: string, sourceTrust: PlaygroundTrust) => {
    scanSeq.current += 1
    const seq = scanSeq.current
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current)
      timerRef.current = null
    }
    aiAbortRef.current?.abort()
    aiAbortRef.current = null

    if (sourceText.trim() === '') {
      setPhase('idle')
      setResult(null)
      setAiState({ phase: 'idle', result: null, privacy: null })
      return
    }

    setPhase('scanning')
    setAiState({ phase: 'pending', result: null, privacy: null })

    // Advisory request overlaps the short local scan animation so the
    // deterministic verdict never waits on the network or a model.
    const controller = new AbortController()
    aiAbortRef.current = controller
    requestAdvisory(sourceText, sourceTrust, controller.signal)
      .then((response) => {
        if (scanSeq.current !== seq) return
        setAiState({ phase: 'done', result: response.ai, privacy: response.privacy })
      })
      .catch(() => {
        if (scanSeq.current !== seq) return
        setAiState({
          phase: 'done',
          result: {
            status: 'error',
            message: 'The advisory could not be loaded. Deterministic checks still run.',
          },
          privacy: null,
        })
      })

    const reduce =
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    timerRef.current = window.setTimeout(
      () => {
        timerRef.current = null
        if (scanSeq.current !== seq) return
        setResult({
          snapshotText: sourceText,
          snapshotTrust: sourceTrust,
          evaluation: evaluatePayload(sourceText, sourceTrust),
        })
        setPhase('done')
      },
      reduce ? REDUCED_SCAN_MS : SCAN_MS,
    )
  }, [])

  useEffect(() => {
    const first = PLAYGROUND_EXAMPLES[0]
    // Deferred one tick so the first paint shows the example before scanning
    // starts (also keeps state updates out of the effect body).
    const startId = window.setTimeout(() => runScan(first.code, first.trust), 0)
    return () => {
      window.clearTimeout(startId)
      scanSeq.current += 1
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current)
        timerRef.current = null
      }
      aiAbortRef.current?.abort()
    }
  }, [runScan])

  const chooseExample = (example: PlaygroundExample) => {
    setExampleId(example.id)
    setText(example.code)
    setTrust(example.trust)
    runScan(example.code, example.trust)
  }

  const changeTrust = (next: PlaygroundTrust) => {
    if (next === trust) return
    setTrust(next)
    runScan(text, next)
  }

  const onTextChange = (value: string) => {
    setText(value)
    if (exampleId !== null) setExampleId(null)
  }

  const onTextKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === 'Enter' && (event.metaKey || event.ctrlKey)) {
      event.preventDefault()
      if (phase !== 'scanning' && text.trim() !== '') runScan(text, trust)
    }
  }

  const activeExample = exampleId
    ? (PLAYGROUND_EXAMPLES.find((example) => example.id === exampleId) ?? null)
    : null
  const inputLabel = activeExample ? activeExample.file : 'Custom payload'
  const scanning = phase === 'scanning'
  const doneResult = phase === 'done' ? result : null
  const evaluation = doneResult ? doneResult.evaluation : null
  const action: PlaygroundAction | null = evaluation ? evaluation.decision.action : null
  const output = evaluation ? evaluation.output : null
  const snapshotTrust = doneResult ? doneResult.snapshotTrust : null
  const signals = evaluation && snapshotTrust ? buildSignals(evaluation.decision, snapshotTrust) : []
  const stale =
    phase === 'done' &&
    result !== null &&
    (text !== result.snapshotText || trust !== result.snapshotTrust)

  const aiStatus: 'idle' | 'pending' | AdvisoryStatus = scanning
    ? 'pending'
    : phase === 'done' && aiState.phase === 'done' && aiState.result
      ? aiState.result.status
      : aiState.phase === 'pending'
        ? 'pending'
        : 'idle'

  const announcement =
    scanning
      ? 'Scanning payload.'
      : phase === 'done' && evaluation && action
        ? `Verdict ${action.toUpperCase()}. ${verdictSummary(evaluation)}`
        : 'Playground ready.'

  const outputChip = output ? OUTPUT_CHIP[output.mode] : null

  return (
    <section
      id="playground"
      className="section playground"
      data-veil-section="1"
      aria-labelledby="playground-title"
    >
      <div className="shell">
        <header className="section__head playground__head">
          <p className="eyebrow" data-reveal>
            <span>Live</span>
            <span className="eyebrow__rule" aria-hidden="true" />
            <span>Try PromptVeil · Playground</span>
          </p>

          <div className="section__headline playground__headline">
            <h2 id="playground-title" data-reveal>
              Paste a payload. <em>Watch it decide.</em>
            </h2>
            <p
              className="section__intro"
              data-reveal
              style={{ '--reveal-delay': '0.1s' } as CSSProperties}
            >
              Three synthetic examples run through the real shared engine in your browser. Scan
              one, see the deterministic verdict and what would be shared, then read a separate
              AI advisory that can never change it.
            </p>
          </div>
        </header>

        <div className="pg-tabs" role="group" aria-label="Synthetic example payloads" data-reveal>
          {PLAYGROUND_EXAMPLES.map((example) => {
            const selected = exampleId === example.id
            return (
              <button
                key={example.id}
                type="button"
                className={`pg-tab ${selected ? 'is-active' : ''}`}
                aria-pressed={selected}
                data-example={example.id}
                onClick={() => chooseExample(example)}
              >
                <span className="pg-tab__expect mono">{example.expect}</span>
                <span className="pg-tab__label">{example.tab}</span>
                <span className="pg-tab__file mono">{example.file}</span>
              </button>
            )
          })}
        </div>

        <div className="pg-grid">
          <div className="pg-col">
            <div className="pg-card pg-editor" data-reveal>
              <header className="pg-bar">
                <span className="mono pg-bar__title">
                  Input · <span className="pg-bar__file">{inputLabel}</span>
                </span>
                <span className="chip chip--warn">
                  <span className="dot" />
                  Synthetic
                </span>
              </header>

              <p className="pg-editor__note">
                {activeExample
                  ? activeExample.note
                  : 'Custom payload. Edit freely and scan again — nothing is stored.'}
              </p>

              <div className="pg-editor__field">
                <label htmlFor="pg-input" className="sr-only">
                  Payload to scan
                </label>
                <textarea
                  id="pg-input"
                  className="pg-editor__input"
                  value={text}
                  onChange={(event) => onTextChange(event.target.value)}
                  onKeyDown={onTextKeyDown}
                  spellCheck={false}
                  autoCapitalize="off"
                  autoCorrect="off"
                  maxLength={MAX_CHARS}
                  rows={15}
                  placeholder="Paste code, a README, or any text you plan to share with an AI assistant…"
                  aria-describedby="pg-trust-hint"
                />
              </div>

              <div className="pg-editor__controls">
                <div className="pg-trust">
                  <span className="pg-label mono">Source trust</span>
                  <div className="pg-trust__options" role="group" aria-label="Source trust">
                    <button
                      type="button"
                      className={`pg-trust__option ${trust === 'trusted' ? 'is-active' : ''}`}
                      aria-pressed={trust === 'trusted'}
                      data-trust="trusted"
                      onClick={() => changeTrust('trusted')}
                    >
                      My own text
                    </button>
                    <button
                      type="button"
                      className={`pg-trust__option ${trust === 'untrusted' ? 'is-active' : ''}`}
                      aria-pressed={trust === 'untrusted'}
                      data-trust="untrusted"
                      onClick={() => changeTrust('untrusted')}
                    >
                      Untrusted content
                    </button>
                  </div>
                  <p className="pg-trust__hint" id="pg-trust-hint">
                    {trust === 'trusted'
                      ? 'Treated as yours: credentials are still scanned and redacted; hidden-instruction rules are skipped.'
                      : 'Treated as untrusted: credential patterns and hidden-instruction patterns are both scanned.'}
                  </p>
                </div>

                <div className="pg-editor__actions">
                  <span className="pg-editor__count mono" aria-hidden="true">
                    {text.length.toLocaleString('en-US')} / {MAX_CHARS.toLocaleString('en-US')}
                  </span>
                  <button
                    type="button"
                    className="button button--install pg-scan-button"
                    onClick={() => runScan(text, trust)}
                    disabled={scanning || text.trim() === ''}
                  >
                    {scanning ? 'Scanning…' : 'Scan payload'}
                    <span className="button__arrow" aria-hidden="true">
                      →
                    </span>
                  </button>
                </div>
              </div>
            </div>

            <p className="pg-footnote" data-reveal>
              Deterministic scan runs locally on the shared PromptVeil core in{' '}
              <code>products/agent-guard/core</code>. Pattern rules cover the shapes documented
              in the evidence section — not every possible secret or attack.
            </p>
          </div>

          <div className="pg-col pg-col--results">
            <section
              className="pg-card pg-verdict"
              data-phase={phase}
              data-decision={action ?? 'pending'}
              data-reveal
              aria-labelledby="pg-verdict-title"
            >
              <header className="pg-bar">
                <span className="mono pg-bar__title" id="pg-verdict-title">
                  Deterministic verdict
                </span>
                <span className={`chip ${scanning ? 'chip--violet' : 'chip--live'}`}>
                  <span className="dot" />
                  {scanning ? 'Scanning' : 'Shared engine · local'}
                </span>
              </header>

              <div className="pg-verdict__stage" aria-busy={scanning}>
                {scanning && (
                  <div className="pg-scan" role="status">
                    <div className="pg-scan__track" aria-hidden="true">
                      <span className="pg-scan__beam" />
                    </div>
                    <p className="pg-scan__title">Scanning locally…</p>
                    <p className="pg-scan__copy">
                      Checking credential shapes, hidden-instruction patterns and policy.
                    </p>
                  </div>
                )}

                {!scanning && evaluation && action && snapshotTrust && (
                  <div className={`pg-verdict__body pg-verdict__body--${action}`}>
                    <div className="pg-verdict__headline">
                      <span className="pg-verdict__word">{action.toUpperCase()}</span>
                      <span className="pg-verdict__signal" aria-hidden="true" />
                    </div>
                    <p className="pg-verdict__summary">{verdictSummary(evaluation)}</p>
                    <dl className="pg-verdict__meta">
                      <div>
                        <dt className="mono">Reason</dt>
                        <dd>{REASON_LABEL[evaluation.decision.reason] ?? evaluation.decision.reason}</dd>
                      </div>
                      <div>
                        <dt className="mono">Source trust</dt>
                        <dd>{snapshotTrust === 'trusted' ? 'Your own text' : 'Untrusted content'}</dd>
                      </div>
                      <div>
                        <dt className="mono">Policy</dt>
                        <dd>
                          {action === 'block'
                            ? 'Block and withhold'
                            : action === 'redact'
                              ? 'Redact, then allow'
                              : 'Allow unchanged'}
                        </dd>
                      </div>
                    </dl>
                    {stale && (
                      <p className="pg-stale" role="status">
                        Input edited after this scan — scan again to refresh the verdict.
                      </p>
                    )}
                  </div>
                )}

                {!scanning && !evaluation && (
                  <div className="pg-verdict__empty">
                    <p className="pg-scan__title">Waiting for a payload</p>
                    <p className="pg-scan__copy">
                      Paste text above, then press Scan payload or Ctrl/⌘ + Enter.
                    </p>
                  </div>
                )}
              </div>

              {!scanning && evaluation && snapshotTrust && (
                <div className="pg-signals">
                  <p className="pg-label mono">Detection signals</p>
                  {signals.length > 0 ? (
                    <ul className="pg-signals__list">
                      {signals.map((signal) => (
                        <li key={signal.key} className={`pg-signal pg-signal--${signal.kind}`}>
                          <div className="pg-signal__top">
                            <span className={`pg-sev pg-sev--${signal.severity}`}>
                              {signal.severity}
                            </span>
                            <span className="pg-signal__label">{signal.label}</span>
                            {signal.count > 1 && (
                              <span className="pg-signal__count mono">×{signal.count}</span>
                            )}
                          </div>
                          <p className="pg-signal__copy">{signal.description}</p>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="pg-signals__none">
                      {snapshotTrust === 'trusted'
                        ? 'No credential pattern matched. Hidden-instruction rules were not run because the text is marked as your own.'
                        : 'No credential pattern and no hidden-instruction pattern matched.'}
                    </p>
                  )}
                </div>
              )}
            </section>

            <section
              className="pg-card pg-output"
              data-mode={output ? output.mode : 'none'}
              data-reveal
              aria-labelledby="pg-output-title"
            >
              <header className="pg-bar">
                <span className="mono pg-bar__title" id="pg-output-title">
                  What would be shared
                </span>
                {phase === 'done' && outputChip && (
                  <span className={`chip ${outputChip.className}`}>
                    <span className="dot" />
                    {outputChip.label}
                  </span>
                )}
              </header>

              {phase === 'done' && output ? (
                output.mode === 'withheld' ? (
                  <div className="pg-withheld">
                    <span className="pg-withheld__mark" aria-hidden="true" />
                    <div>
                      <p className="pg-withheld__title">Payload withheld</p>
                      <p className="pg-withheld__copy">
                        Blocked content is not echoed here and would not continue to the
                        assistant. Edit the text or mark it as your own to run another scan.
                      </p>
                    </div>
                  </div>
                ) : (
                  <pre
                    className="pg-output__pre"
                    tabIndex={0}
                    aria-label={
                      output.mode === 'sanitized'
                        ? 'Sanitized output text'
                        : 'Payload text unchanged'
                    }
                  >
                    <code>{renderOutputText(output.text ?? '', output.mode === 'sanitized')}</code>
                  </pre>
                )
              ) : (
                <div className="pg-output__placeholder" aria-hidden="true">
                  <span />
                  <span />
                  <span />
                </div>
              )}
            </section>

            <section
              className={`pg-card pg-ai pg-ai--${aiStatus}`}
              data-ai-status={aiStatus}
              data-reveal
              aria-labelledby="pg-ai-title"
              aria-live="polite"
            >
              <header className="pg-bar">
                <span className="mono pg-bar__title" id="pg-ai-title">
                  AI advisory
                </span>
                <span className="chip chip--violet">Advisory only</span>
              </header>

              <div className="pg-ai__body">
                <p className="pg-ai__note">
                  A model reviews the sanitized text for hidden instructions. It is a second
                  opinion and never changes the deterministic verdict.
                </p>
                <AdvisoryBody state={aiState} action={action} trust={snapshotTrust} />
              </div>

              <footer className="pg-ai__privacy">{privacyLine(phase, aiState)}</footer>
            </section>
          </div>
        </div>

        <p className="sr-only" role="status" aria-live="polite">
          {announcement}
        </p>
      </div>
    </section>
  )
}
