export const PLAYGROUND_SURFACE: string
export const MAX_TEXT_CHARS: number
export const MAX_AI_CHARS: number
export const MAX_BODY_BYTES: number
export const DEFAULT_AI_BASE_URL: string
export const DEFAULT_AI_MODEL: string
export const DEFAULT_AI_TIMEOUT_MS: number
export const DEFAULT_AI_PROVIDER_ORDER: string[]
export const VERCEL_AI_PROVIDER_ORDER: string[]
export const DEFAULT_OPENROUTER_ENDPOINT: string
export const DEFAULT_OPENROUTER_MODELS: string[]
export const DEFAULT_GEMINI_ENDPOINT: string
export const DEFAULT_GEMINI_MODEL: string
export const GEMINI_API_REVISION: string
export const DEFAULT_OLLAMA_BASE_URL: string
export const DEFAULT_OLLAMA_MODEL: string
export const AI_SYSTEM_PROMPT: string

export interface ParsedRequest {
  ok: boolean
  status?: number
  code?: string
  message?: string
  value?: unknown
}

export function createPlaygroundConfig(): unknown
export function parseProviderOrder(
  env?: Record<string, string | undefined>,
  options?: { runtime?: string },
): string[]
export function resolveAiConfig(
  env?: Record<string, string | undefined>,
  options?: { runtime?: string },
): Record<string, unknown>
export function buildUserMessage(sanitizedText: string): string
export function parseAiAnalysis(content: unknown): Record<string, unknown> | null
export function handleAnalyzeRequest(
  body: unknown,
  options?: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }>
export function readJsonBody(req: unknown, options?: { limit?: number }): Promise<ParsedRequest>
export function writeJson(res: unknown, status: number, body: unknown): void
export function handleNodeRequest(req: unknown, res: unknown, options?: Record<string, unknown>): Promise<void>
