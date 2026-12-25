import type { PlaygroundTrust } from './engine'

export interface AdvisoryAnalysis {
  classification: 'malicious' | 'suspicious' | 'benign'
  confidence: number
  summary: string
  indicators: string[]
}

export type AdvisoryStatus = 'ok' | 'unconfigured' | 'timeout' | 'error' | 'invalid-response'

export type AdvisoryResult =
  | { status: 'ok'; provider: string; model: string; analysis: AdvisoryAnalysis }
  | { status: Exclude<AdvisoryStatus, 'ok'>; provider?: string; model?: string; message: string }

export interface AdvisoryPrivacy {
  aiRequestSent: boolean
  aiReceivedSanitizedText: boolean
  secretsRedactedBeforeAi: number
  aiPayloadTruncated?: boolean
}

export interface AdvisoryResponse {
  ai: AdvisoryResult
  privacy: AdvisoryPrivacy | null
}

const CLIENT_TIMEOUT_MS = 48000
const CLASSIFICATIONS = new Set(['malicious', 'suspicious', 'benign'])

function isAnalysis(value: unknown): value is AdvisoryAnalysis {
  if (!value || typeof value !== 'object') return false
  const candidate = value as Record<string, unknown>
  return (
    typeof candidate.classification === 'string' &&
    CLASSIFICATIONS.has(candidate.classification) &&
    typeof candidate.confidence === 'number' &&
    Number.isFinite(candidate.confidence) &&
    typeof candidate.summary === 'string' &&
    candidate.summary.trim() !== '' &&
    Array.isArray(candidate.indicators) &&
    candidate.indicators.every((item) => typeof item === 'string')
  )
}

function fallbackError(message: string): AdvisoryResponse {
  return { ai: { status: 'error', message }, privacy: null }
}

/**
 * Ask the server for the optional AI advisory. Never throws: every failure
 * becomes a typed advisory status so the deterministic verdict can stand alone.
 */
export async function requestAdvisory(
  text: string,
  trust: PlaygroundTrust,
  signal?: AbortSignal,
): Promise<AdvisoryResponse> {
  const controller = new AbortController()
  let timedOut = false
  const timer = window.setTimeout(() => {
    timedOut = true
    controller.abort()
  }, CLIENT_TIMEOUT_MS)
  const onCallerAbort = () => controller.abort()
  if (signal) {
    if (signal.aborted) controller.abort()
    else signal.addEventListener('abort', onCallerAbort, { once: true })
  }

  try {
    const response = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text, trust }),
      signal: controller.signal,
    })

    if (!response.ok) {
      let detail = ''
      try {
        const payload = (await response.json()) as { message?: unknown }
        if (typeof payload.message === 'string') detail = payload.message
      } catch {
        /* non-JSON error body */
      }
      const message =
        response.status === 404
          ? 'The advisory service is not available on this deployment (HTTP 404). Deterministic checks still run.'
          : detail || `The advisory service returned HTTP ${response.status}. Deterministic checks still run.`
      return fallbackError(message)
    }

    let payload: unknown
    try {
      payload = await response.json()
    } catch {
      return {
        ai: { status: 'invalid-response', message: 'The advisory service returned an unreadable response.' },
        privacy: null,
      }
    }

    const record = (payload && typeof payload === 'object' ? payload : {}) as Record<string, unknown>
    const aiRaw = record.ai as Record<string, unknown> | undefined
    const privacyRaw = record.privacy as Record<string, unknown> | undefined
    const privacy: AdvisoryPrivacy | null =
      privacyRaw && typeof privacyRaw === 'object'
        ? {
            aiRequestSent: Boolean(privacyRaw.aiRequestSent),
            aiReceivedSanitizedText: Boolean(privacyRaw.aiReceivedSanitizedText),
            secretsRedactedBeforeAi: Number(privacyRaw.secretsRedactedBeforeAi) || 0,
            aiPayloadTruncated: Boolean(privacyRaw.aiPayloadTruncated),
          }
        : null

    if (!aiRaw || typeof aiRaw.status !== 'string') {
      return { ai: { status: 'invalid-response', message: 'The advisory service returned an unexpected payload.' }, privacy }
    }

    if (aiRaw.status === 'ok') {
      if (isAnalysis(aiRaw.analysis)) {
        return {
          ai: {
            status: 'ok',
            provider: typeof aiRaw.provider === 'string' ? aiRaw.provider : 'AI provider',
            model: typeof aiRaw.model === 'string' ? aiRaw.model : 'unknown model',
            analysis: aiRaw.analysis,
          },
          privacy,
        }
      }
      return {
        ai: { status: 'invalid-response', message: 'The AI advisory did not match the expected format, so it was discarded.' },
        privacy,
      }
    }

    const status = aiRaw.status as Exclude<AdvisoryStatus, 'ok'>
    if (!['unconfigured', 'timeout', 'error', 'invalid-response'].includes(status)) {
      return { ai: { status: 'error', message: 'The advisory service returned an unknown status.' }, privacy }
    }

    return {
      ai: {
        status,
        provider: typeof aiRaw.provider === 'string' ? aiRaw.provider : undefined,
        model: typeof aiRaw.model === 'string' ? aiRaw.model : undefined,
        message:
          typeof aiRaw.message === 'string' && aiRaw.message
            ? aiRaw.message
            : 'AI review is unavailable. Deterministic checks still apply.',
      },
      privacy,
    }
  } catch {
    if (signal?.aborted && !timedOut) {
      // Caller cancelled (a newer scan started) — resolve quietly; the caller
      // discards results from stale scans by sequence number.
      return { ai: { status: 'error', message: 'Superseded by a newer scan.' }, privacy: null }
    }
    if (timedOut) {
      return {
        ai: {
          status: 'timeout',
          message: 'The advisory service did not respond in time. Deterministic checks still apply.',
        },
        privacy: null,
      }
    }
    return fallbackError('Could not reach the advisory service. Deterministic checks still run.')
  } finally {
    window.clearTimeout(timer)
    signal?.removeEventListener('abort', onCallerAbort)
  }
}
