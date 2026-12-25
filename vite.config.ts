import type { IncomingMessage, ServerResponse } from 'node:http'
import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv, type Plugin } from 'vite'
import { handleAnalyzeRequest, readJsonBody, writeJson } from './server/analyze.js'

/**
 * Serves POST /api/analyze in `vite dev` and `vite preview` with the same
 * handler the Vercel function (api/analyze.js) uses. Keeps the playground's AI
 * advisory working locally without a second server or exposing keys to the client.
 */
function analyzeApiPlugin(env: Record<string, string | undefined>): Plugin {
  const middleware = (req: IncomingMessage, res: ServerResponse, next: (err?: unknown) => void) => {
    const path = (req.url ?? '').split('?')[0]
    if (path !== '/api/analyze') {
      next()
      return
    }
    void (async () => {
      if (req.method !== 'POST') {
        res.setHeader('Allow', 'POST')
        writeJson(res, 405, { error: 'method-not-allowed', message: 'Use POST /api/analyze.' })
        return
      }
      const parsed = await readJsonBody(req)
      if (!parsed.ok) {
        writeJson(res, parsed.status ?? 400, { error: parsed.code, message: parsed.message })
        return
      }
      const result = await handleAnalyzeRequest(parsed.value, { env })
      writeJson(res, result.status, result.body)
    })().catch(() => {
      try {
        writeJson(res, 500, { error: 'internal-error', message: 'Unexpected server error.' })
      } catch {
        /* response already finished */
      }
    })
  }

  return {
    name: 'promptveil-analyze-api',
    configureServer(server) {
      server.middlewares.use(middleware)
    },
    configurePreviewServer(server) {
      server.middlewares.use(middleware)
    },
  }
}

// https://vite.dev/config/
export default defineConfig(({ mode }) => {
  // Load .env / .env.local for server-side use only. Real process env wins,
  // including explicit empty strings (used to force deterministic QA runs).
  const fileEnv = loadEnv(mode, process.cwd(), '')
  const env: Record<string, string | undefined> = { ...fileEnv, ...process.env }
  return {
    plugins: [react(), analyzeApiPlugin(env)],
  }
})
