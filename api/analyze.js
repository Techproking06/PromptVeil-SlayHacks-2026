/*
 * Vercel serverless entry point for POST /api/analyze (hackathon addition).
 *
 * Runs the same shared core + AI advisory code as the local Vite middleware in
 * vite.config.ts. Keys are read from server env only; see server/analyze.js.
 * The Vercel runtime marker selects the Gemini → OpenRouter default and disables
 * local Ollama so serverless functions never call 127.0.0.1.
 */
import { handleNodeRequest } from '../server/analyze.js'

export default async function handler(req, res) {
  await handleNodeRequest(req, res, { env: process.env, runtime: 'vercel' })
}
