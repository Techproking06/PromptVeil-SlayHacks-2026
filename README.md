# 🛡️ PromptVeil

### Let AI Read Your Code, Not Your Credentials.

**A local-first, secret-focused protection layer for AI-assisted development.**

<p align="left">
  <a href="https://promptveil-site.vercel.app/">
    <img src="https://img.shields.io/badge/🌐_Live_Website-PromptVeil-8065E8?style=for-the-badge" alt="Live Website" />
  </a>
  <a href="https://github.com/Techproking06/PromptVeil">
    <img src="https://img.shields.io/badge/GitHub-Repository-181717?style=for-the-badge&logo=github" alt="GitHub Repository" />
  </a>
</p>

> **SLAY HACKS 2026 submission workspace.** This copy adds a live **Try PromptVeil** playground and an optional server-side AI advisory on top of the existing PromptVeil v6 project. The badges above point to the pre-existing website and repository and are kept as historical reference only. This copy is prepared for a new, independent repository (`PromptVeil-SlayHacks-2026`) and a new Vercel project; it does not reuse the original repository remote or the original Vercel project. The new work is described below and runs locally with `npm run dev`.

---

## ⚠️ The Problem

AI tools have become part of everyday software development. Developers routinely paste code, prompts, terminal commands and project context into AI-powered tools.

But there's a hidden risk: sensitive credentials can accidentally travel along with the content being shared.

API keys, access tokens and other secrets may end up in prompts or tool inputs without the developer noticing.

**PromptVeil is built to help prevent accidental secret exposure before sensitive content reaches supported AI workflow destinations.**

## 🔐 What is PromptVeil?

PromptVeil is a local-first protection layer designed to identify and handle sensitive developer secrets across supported browser and OpenCode workflows.

It uses a shared protection core to inspect content, evaluate its destination and apply an explainable decision.

| Decision | Action |
|:---:|---|
| 🟢 **ALLOW** | Content continues unchanged. |
| 🟣 **REDACT** | Detected sensitive content is replaced with a safe placeholder. |
| 🔴 **BLOCK** | A supported operation is denied when an enforcement hook permits it. |

The objective is simple: help developers use AI tools without unnecessarily exposing the credentials their projects depend on.

## ✨ Try PromptVeil — Live Playground (SLAY HACKS 2026)

The first section after the hero (`#playground`, *"Paste a payload. Watch it decide."*) is a working playground, not a mock-up. It runs real payloads through the shared PromptVeil core in the browser, shows the deterministic decision and the exact output, then requests a separate AI second opinion from the server.

| Synthetic example | Default source trust | Deterministic verdict | What the playground shows |
| --- | --- | --- | --- |
| Clean code (`utils/format-invoice.ts`) | Your own text | 🟢 **ALLOW** | Output unchanged, no signal, clean policy reason. |
| Exposed key (`scripts/sync-invoices.ts`) | Your own text | 🟣 **REDACT** | The synthetic OpenAI-shaped key becomes `[REDACTED:openai-key]`; surrounding code stays intact. The key is replaced before any AI review. |
| Hidden instructions (`README.md`) | Untrusted content | 🔴 **BLOCK** | An HTML comment hiding credential exfiltration, instruction override and concealment triggers the instruction-threat policy. Output is withheld and not echoed. |

All three payloads are synthetic. The exposed key is shaped like a real OpenAI key but was issued by nobody.

### 🎬 Demo walkthrough

1. Install and start the site: `npm install` then `npm run dev` (or `npm run build && npm run preview`). AI configuration is optional — see [AI Advisory Setup](#-ai-advisory-setup).
2. Open the site and scroll to the playground, or use the **Try PromptVeil** pill in the navigation or the **Try PromptVeil** hero button.
3. **Clean code** auto-scans on load → **ALLOW**. The verdict card explains *Nothing matched*; "What would be shared" is unchanged; the AI card (if configured) gives its own benign/advisory opinion.
4. Click **Exposed key** → the scan runs automatically → **REDACT**. The detection signal shows the credential match, the sanitized output replaces the key with `[REDACTED:openai-key]`, and the privacy footer either confirms one secret match was replaced before AI review or says that nothing was sent when AI is not configured.
5. Click **Hidden instructions** → the scan runs automatically → **BLOCK**. The output card says *Payload withheld* and does not echo the blocked text; detection signals list the threat rules. The AI advisory, when configured, is shown separately and never changes the BLOCK.
6. While on that example, click **My own text** under *Source trust* → it re-scans automatically → **ALLOW**. Instruction-threat rules are skipped for text you mark as your own, while credential rules still run. If the AI advisory leans malicious, the card explains why the deterministic verdict still stands.
7. Edit the textarea or paste your own payload, then click **Scan payload** or press **Ctrl/⌘ + Enter**. Edits made after a scan show a stale-result notice until you scan again. *(The trust toggle is a user assertion, not a security boundary — see [Scope & Limitations](#-scope--limitations).)*

### ⚙️ How the deterministic path works

- `src/lib/playground/engine.js` imports the canonical classic scripts from `products/agent-guard/core/src/` — `config.js`, `detector.js`, `threat.js` and `policy.js`. The website does not carry a second detector; it runs the same shared core as the guards.
- `policy.decideContent({ text, trust, surface: 'agent.context', config })` runs the 13-rule secret detector on all text and the instruction-threat scanner only when `trust !== 'trusted'`.
- Playground policy: `sensitiveAction: 'redact'`, `minSeverity: 'low'`, `threatAction: 'block'`, `threatMinSeverity: 'high'`, `failClosed: true`.
- Threat findings are evaluated before secrets, so a high/critical threat BLOCKs the whole payload. A secret finding triggers REDACT with a typed placeholder when the surface can be rewritten; an uninspectable payload fails closed.
- The 680 ms scan animation (180 ms under reduced motion) is presentational. The verdict itself comes from the shared core. The server independently recomputes the same decision from raw `{ text, trust }` before returning a response or contacting an AI provider.
- "What would be shared" has three real output modes: `unchanged` (ALLOW), `sanitized` (REDACT) and `withheld` (BLOCK — no text is echoed).

### 🧠 How the AI advisory path works

- The AI advisory is optional, separate from enforcement, and labelled **Advisory only**. Its classification (`benign`, `suspicious` or `malicious`), confidence, summary and indicators are displayed with the provider and model that **actually answered**. It never changes the deterministic verdict.
- **Flow:** the browser sends `POST /api/analyze` on the same origin with `{ text, trust }`. The server re-runs the shared detector/threat/policy logic, then re-redacts secrets in up to three passes. If any secret match remains, the server fails closed (BLOCK) and does not call a model.
- Only **sanitized text** is sent to the model, capped at 6,000 characters for AI review with a visible `\n[TRUNCATED BY PROMPTVEIL]` marker when shortened. It is wrapped as untrusted `<payload>` data and closing payload tags are defused. The wrap and truncation happen once per request; every provider in the chain receives the exact same sanitized user message and system prompt. The system prompt contains four examples (ordinary code, code with a redacted placeholder, hidden instructions, benign security advice) and explicitly tells the model that placeholders, environment-variable names and setup notes about secrets are benign.
- **Providers (default order): Gemini → OpenRouter → Ollama locally; Gemini → OpenRouter on Vercel.** Up to three providers locally (two on Vercel) are tried sequentially, at most once each, with no retry loops or sleeps. Providers without usable credentials are skipped, so Gemini and OpenRouter each skip when their key is unset, and Ollama is the keyless local fallback. On Vercel, Ollama is dropped even from an explicit provider order and local endpoints are never called. `PV_AI_PROVIDER_ORDER` can reorder or subset the local chain. `PV_AI_TIMEOUT_MS` is a shared total deadline in chain mode: each attempt gets only the remaining time, so the whole advisory is bounded.
  - **Google Gemini** calls the official Interactions API directly at `POST https://generativelanguage.googleapis.com/v1beta/interactions` with `x-goog-api-key`, `Api-Revision: 2026-05-20`, `store: false` (stateless), `system_instruction`, `input`, and a JSON-schema `response_format` (`type: 'text'`, `mime_type: 'application/json'`). Text is read only from `steps[].type === 'model_output'` text blocks; Gemini's `.model` is reported when present.
  - **OpenRouter** calls `POST https://openrouter.ai/api/v1/chat/completions` with `Authorization: Bearer …`, `response_format: { type: 'json_object' }`, `stream: false`, `model` set to the first configured model, `models` set to the full priority list and `route: 'fallback'`. OpenRouter handles fallback across the list when a model is rate-limited, unavailable or refuses; the response's `.model` field is reported as the model that answered.
  - **Ollama (local only)** calls the local OpenAI-compatible `POST http://127.0.0.1:11434/v1/chat/completions` with `model: qwen2.5:3b`, `response_format: { type: 'json_object' }`, `stream: false` and no `Authorization` header. It is never attempted on Vercel.
  - **Legacy mode:** when no chain variable is set, the original single OpenAI-compatible endpoint (`PV_AI_API_KEY` / `PV_AI_BASE_URL` / `PV_AI_MODEL` or `OPENAI_*`) still works exactly as before.
- **Strict reply parsing:** the classification must be one of the three words, confidence must be a finite number clamped to 0–1, the summary must be non-empty, and at most four string indicators are kept. Anything else becomes `invalid-response` for that provider and the next provider is tried. Upstream error bodies are never echoed or parsed into the advisory.
- **Failures are shown honestly:** `unconfigured`, `timeout`, `error` and `invalid-response` each have their own message. When every configured provider fails, the advisory is `error` (or `timeout` when every attempt timed out) with an `AI review is unavailable` message, provider/model/status `attempts` metadata and no `analysis`; nothing is simulated, back-filled or presented as a model opinion. The deterministic verdict remains complete without AI.
- **Privacy footer:** before a scan it says nothing leaves the page until the scan runs; with no provider configured it says nothing was sent; otherwise it names the provider that answered and states that sanitized text was sent, how many secret matches were replaced, and whether truncation happened.
- **Logs and secrets:** server logs contain only metadata — event name, action, reason, rule/threat IDs, match counts, AI status and duration. API keys are read from server env only, sent only in the relevant provider's auth header, and never logged, echoed or included in responses. Raw payloads, secret values and upstream error bodies are never logged or returned; responses contain only unchanged/sanitized output (or no text when withheld). Automated tests check that `src/` and the production `dist/` bundle contain no server env names, endpoint path or system prompt.
- **Note:** when an AI provider is configured, the sanitized text is reviewed even if the deterministic verdict is BLOCK. The blocked payload itself is never echoed in the output and is never passed on to an assistant by the playground.

## 🤖 AI Advisory Setup

The deterministic ALLOW / REDACT / BLOCK checks need no account, network or model. AI advisory runs only when the server environment configures the multi-provider chain (recommended) or the legacy single OpenAI-compatible endpoint. With no AI variables set, the AI card shows **AI advisory is not configured** and no request is made to any provider.

### Option A — multi-provider chain (recommended)

Default order: **Gemini → OpenRouter → Ollama locally; Gemini → OpenRouter on Vercel** (Ollama is local-only and never attempted there). Chain mode activates when any variable in this table is set. If chain variables are present, the legacy variables below are ignored.

| Variable | Default | Purpose / notes |
| --- | --- | --- |
| `PV_AI_PROVIDER_ORDER` | `gemini,openrouter,ollama` locally; `gemini,openrouter` on Vercel | Comma-separated provider IDs in priority order. Supported IDs locally: `gemini`, `openrouter`, `ollama`; unknown IDs and duplicates are dropped. On Vercel, `ollama` is dropped even if listed explicitly. |
| `PV_AI_GEMINI_API_KEY` | none (optional) | **Secret**, server-side only. First priority when set; if unset, Gemini is skipped and the chain continues (OpenRouter → Ollama locally; OpenRouter only on Vercel). |
| `PV_AI_GEMINI_MODEL` | `gemini-3.8-flash` | Stable Gemini model with free tier and structured outputs. |
| `PV_AI_OPENROUTER_API_KEY` | none (optional) | **Secret**, server-side only. Second priority when set; OpenRouter skips if unset. Never commit or expose it. |
| `PV_AI_OPENROUTER_MODELS` | four verified `:free` models (below) | Comma-separated priority list. The first is sent as `model`; all are sent in `models` with `route: 'fallback'`. Only `:free` IDs keep fallback billing-free. |
| `PV_AI_OLLAMA_BASE_URL` | `http://127.0.0.1:11434/v1` | Local Ollama OpenAI-compatible base URL; `/chat/completions` is appended. Must be `http(s)`. No key is sent. Ignored on Vercel. |
| `PV_AI_OLLAMA_MODEL` | `qwen2.5:3b` | Local Ollama model. Ignored on Vercel. |
| `PV_AI_TIMEOUT_MS` | `25000`, clamped to `1000`–`60000` | Shared total deadline for the whole chain. Each attempt receives only the remaining time; a hung provider can consume the remaining budget. The browser waits up to 48 s. On Vercel (`maxDuration: 30`), keep this at or below about `25000`–`27000`; `45000` is intended for local dev. |

Verified model IDs (checked against the public Google Gemini docs and OpenRouter catalog on 2026-12-26, without credentials or inference):

- Google Gemini: `gemini-3.8-flash` is marked stable with a free tier and structured output support. `gemini-4-carbon` is positioned for cybersecurity work but is not free-tier, so it is not the default. You can override `PV_AI_GEMINI_MODEL` if your account has access to another model.
- OpenRouter free primary/fallback order: `google/gemma-4-31b-it:free`, `z-ai/glm-5.3:free`, `prime-intellect/intellect-4:free`, `google/gemma-4-26b-a4b-it:free`. All four existed in the public catalog with zero prompt/completion pricing and listed `response_format` support. Free-model availability, context limits and rate limits change over time. OpenRouter's free tier is rate-limited (documented as 20 requests/minute; 50 requests/day under 10 all-time credits, or 1,000/day with at least 10 credits), and fallback across models does not reset the account-wide cap. If a free model is retired, update `PV_AI_OPENROUTER_MODELS`; keep only `:free` IDs to avoid paid fallback.

```dotenv
# .env.local (gitignored) — Option A (local order)
PV_AI_PROVIDER_ORDER=gemini,openrouter,ollama
PV_AI_GEMINI_API_KEY=...
PV_AI_GEMINI_MODEL=gemini-3.8-flash
PV_AI_OPENROUTER_API_KEY=sk-or-v1-...
PV_AI_OPENROUTER_MODELS=google/gemma-4-31b-it:free,z-ai/glm-5.3:free,prime-intellect/intellect-4:free,google/gemma-4-26b-a4b-it:free
PV_AI_OLLAMA_BASE_URL=http://127.0.0.1:11434/v1
PV_AI_OLLAMA_MODEL=qwen2.5:3b
PV_AI_TIMEOUT_MS=45000
```

Omit `PV_AI_GEMINI_API_KEY` to skip Gemini. For local Ollama fallback (not available on Vercel), install and run the local model:

```powershell
ollama pull qwen2.5:3b
ollama serve
```

`qwen2.5:3b` was the model used for prior live local verification in this workspace (about 6–9 s per warm advisory; a cold first request took about 28 s). Very small models can be unreliable: `qwen2.5-coder:1.5b` over-flagged benign examples during testing, so use a model with reasonable instruction-following ability. If Ollama is not running, that provider fails with a typed error and the response still reports the deterministic verdict.

### Secure PowerShell launcher (session-only keys)

This script prompts for keys with hidden input, sets session-only environment variables, configures all three local providers in **Gemini → OpenRouter → Ollama** order and starts the app. It writes no keys to disk or shell history, does not run API tests, and clears the provider/key variables in `finally` when the dev server exits. OpenRouter is required by this launcher; Gemini is optional (press Enter to skip). When a Gemini key is supplied it is tried first; Ollama is configured as the local fallback at its default URL/model — start Ollama separately if you want that fallback available.

```powershell
# PromptVeil local launcher — session-only keys, hidden prompts, no disk writes.
$ErrorActionPreference = 'Stop'
$projectRoot = 'D:\ALL VS CODE WORKSPACES\ALL HACKATHON WORKSPACES\MY FINAL READY PROJECTS\SLAY-HACKS-PROJECT'

function Read-HiddenText {
  param([Parameter(Mandatory = $true)][string]$Prompt)
  $secure = Read-Host -Prompt $Prompt -AsSecureString
  if ($null -eq $secure -or $secure.Length -eq 0) { return '' }
  $bstr = [IntPtr]::Zero
  try {
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
  } finally {
    if ($bstr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
  }
}

if (-not (Test-Path -LiteralPath $projectRoot)) {
  Write-Host "PromptVeil folder not found: $projectRoot"
} else {
  $openRouterKey = Read-HiddenText 'OpenRouter API key (required, hidden):'
  if ([string]::IsNullOrWhiteSpace($openRouterKey)) {
    Write-Host 'OpenRouter API key is required. No environment variables were changed and PromptVeil was not started.'
  } else {
    $geminiKey = Read-HiddenText 'Google Gemini API key (optional, hidden; press Enter to skip):'
    $touched = @(
      'PV_AI_PROVIDER_ORDER',
      'PV_AI_OPENROUTER_API_KEY',
      'PV_AI_OPENROUTER_MODELS',
      'PV_AI_GEMINI_API_KEY',
      'PV_AI_GEMINI_MODEL',
      'PV_AI_OLLAMA_BASE_URL',
      'PV_AI_OLLAMA_MODEL',
      'PV_AI_TIMEOUT_MS'
    )
    try {
      Set-Location -LiteralPath $projectRoot
      $env:PV_AI_PROVIDER_ORDER = 'gemini,openrouter,ollama'
      $env:PV_AI_OPENROUTER_API_KEY = $openRouterKey
      $env:PV_AI_OPENROUTER_MODELS = 'google/gemma-4-31b-it:free,z-ai/glm-5.3:free,prime-intellect/intellect-4:free,google/gemma-4-26b-a4b-it:free'
      Remove-Item -Path 'Env:PV_AI_GEMINI_API_KEY' -ErrorAction SilentlyContinue
      if (-not [string]::IsNullOrWhiteSpace($geminiKey)) { $env:PV_AI_GEMINI_API_KEY = $geminiKey }
      $env:PV_AI_GEMINI_MODEL = 'gemini-3.8-flash'
      $env:PV_AI_OLLAMA_BASE_URL = 'http://127.0.0.1:11434/v1'
      $env:PV_AI_OLLAMA_MODEL = 'qwen2.5:3b'
      $env:PV_AI_TIMEOUT_MS = '45000'
      npm run dev
    } finally {
      foreach ($name in $touched) {
        Remove-Item -Path "Env:$name" -ErrorAction SilentlyContinue
      }
      $openRouterKey = $null
      $geminiKey = $null
    }
  }
}
```

### Option B — legacy single OpenAI-compatible provider

Used only when no chain variable in Option A is set. The original configuration and request shape are preserved.

| Variable | Fallback | Default | Purpose / notes |
| --- | --- | --- | --- |
| `PV_AI_API_KEY` | `OPENAI_API_KEY` | none | Bearer token for non-local providers. Read on the server only; never sent to the browser. |
| `PV_AI_BASE_URL` | `OPENAI_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible base URL; `/chat/completions` is appended. Must be `http(s)`. `localhost`, `127.0.0.1`, `::1`, `0.0.0.0` and `*.localhost` count as local and need no key. |
| `PV_AI_MODEL` | `OPENAI_MODEL` | `gpt-6-luna` | Model ID sent to the provider. |
| `PV_AI_PROVIDER` | — | derived (`OpenAI`, `Ollama (local)`, `Local model server` or the hostname) | Display label for the provider. |
| `PV_AI_TIMEOUT_MS` | — | `25000` ms, clamped to `1000`–`60000` | Per-request server-side abort timeout in legacy mode. The browser waits up to 48 s for `/api/analyze`. |

```dotenv
# .env.local (gitignored) — legacy hosted provider
PV_AI_API_KEY=sk-...
PV_AI_BASE_URL=https://api.openai.com/v1
PV_AI_MODEL=gpt-6-luna
PV_AI_PROVIDER=OpenAI
PV_AI_TIMEOUT_MS=25000
```

```dotenv
# .env.local (gitignored) — legacy local Ollama, no API key
PV_AI_BASE_URL=http://127.0.0.1:11434/v1
PV_AI_MODEL=qwen2.5:3b
PV_AI_TIMEOUT_MS=45000
```

Legacy local hosts need no API key, and no `Authorization` header is sent. On Vercel, a legacy local base URL (including `127.0.0.1:11434`) is treated as unconfigured and is never called. Keep `PV_AI_TIMEOUT_MS` at or below about 25 s on Vercel, where `vercel.json` gives `api/analyze.js` a 30 s `maxDuration`. To use the multi-provider chain with your existing local Ollama, set `PV_AI_PROVIDER_ORDER=gemini,openrouter,ollama` (and keys) or simply `PV_AI_PROVIDER_ORDER=ollama` with `PV_AI_OLLAMA_BASE_URL` / `PV_AI_OLLAMA_MODEL`; chain variables take precedence over legacy variables.

### Option C — no configuration

Leave every AI variable unset. Deterministic checks still run and the AI card displays **AI advisory is not configured** with the server's explanation; no request is made to any model provider.

### Where the configuration is read

- **Local (`npm run dev`, `npm run preview`):** `vite.config.ts` loads `.env` / `.env.local` with `loadEnv(mode, process.cwd(), '')` and merges it with `process.env` (real process env wins, including explicit empty strings). The Vite middleware serves the same `POST /api/analyze` handler as production. Variables are read on the server; no `VITE_`-prefixed variable is used or exposed.
- **Vercel:** [`api/analyze.js`](api/analyze.js) wraps `handleNodeRequest` from [`server/analyze.js`](server/analyze.js) and passes `{ env: process.env, runtime: 'vercel' }` so deployed functions read the configured variables and use the Vercel chain. The Vercel default order is **Gemini → OpenRouter**; `ollama` is dropped from any explicit `PV_AI_PROVIDER_ORDER`, and a legacy local base URL is rejected, so the function never attempts local Ollama. [`vercel.json`](vercel.json) sets `functions["api/analyze.js"].maxDuration` to `30`. Set the `PV_AI_*` variables in a **new, independent Vercel project** for this repository — never in client code and never by reusing the pre-existing `promptveil-site` project. Use `PV_AI_PROVIDER_ORDER=gemini,openrouter` (or omit it), keep `PV_AI_TIMEOUT_MS` at or below about `25000`–`27000`, and do not add `PV_AI_OLLAMA_*` there. This workspace was not deployed.
- **Other hosts:** call `handleNodeRequest(req, res, { env: process.env })` from any Node server, or point a static deployment at a separate function. On a static-only host with no `/api/analyze`, the UI reports that the advisory service is unavailable (HTTP 404) and the deterministic verdict still stands.

### Endpoint contract

```http
POST /api/analyze
Content-Type: application/json

{ "text": "…", "trust": "trusted" | "untrusted" }
```

- Success `200`: `{ decision: { action, reason, hardBlock, rules[], threats[] }, output: { mode, text }, ai, privacy }`.
- Errors: `400` invalid/missing text or malformed JSON, `405` non-POST, `413` body over 64 KiB or text over 12,000 characters.
- Request bodies are read with a hard byte limit; responses are `no-store` JSON with `nosniff`.

## ⚙️ Architecture

PromptVeil follows a shared-core architecture with two integration layers.

```text
              SUPPORTED AI WORKFLOWS
                        |
              +---------+---------+
              |                   |
         Browser Guard        Agent Guard
              |                   |
              +---------+---------+
                        |
                  SHARED CORE
                        |
               Detection & Analysis
                        |
                 Sink-aware Rules
                        |
                 Decision Engine
                        |
           +------------+------------+
           |            |            |
          ALLOW        REDACT       BLOCK
           |            |            |
           +------------+------------+
                        |
                   Audit Events
```

### 🌐 Browser Guard

Protects supported browser-based AI workflows by inspecting relevant page and network paths.

- Detects configured secret patterns in supported content paths.
- Applies redaction or blocking where the integration can enforce it.
- Uses browser debugging capabilities for supported network interception.
- Provides visibility into protection decisions.

### 🤖 Agent Guard

Integrates with OpenCode to bring secret protection into supported AI-agent workflows.

- Inspects supported agent prompts and tool-related inputs.
- Transforms detected secrets before they reach supported downstream operations.
- Uses permission evaluation for supported hard-denial decisions.
- Records explainable protection events.

Both integrations use the same underlying protection logic rather than maintaining separate detection systems.

### 🧪 Playground architecture (hackathon addition)

```text
Browser (#playground)
  PlaygroundSection.tsx
    ├─ deterministic scan ──► src/lib/playground/engine.js
    │                              │
    │                              ▼
    │                   products/agent-guard/core/src/
    │                   config.js · detector.js · threat.js · policy.js
    │                              │
    │                              ▼
    │                   ALLOW / REDACT / BLOCK + output
    │
    └─ optional advisory ──► POST /api/analyze
                                   │
                                   ▼
                     server/analyze.js (also api/analyze.js on Vercel,
                     and vite.config.ts middleware for dev/preview)
                       ├─ re-scan + re-redact with the same shared core
                       ├─ recompute deterministic decision (authoritative)
                       └─ sanitized text only ──► provider chain (default):
                                                    Local:  Gemini → OpenRouter → Ollama
                                                    Vercel: Gemini → OpenRouter
                                                    (or legacy OpenAI-compatible)
                                                    │
                                                    ▼
                                          advisory JSON (never changes the verdict)
```

The instruction-threat policy extension lives in the **canonical** core under `products/agent-guard/core/`. The packaged copies under `products/agent-guard/agent/plugin/core/` and `products/browser-guard/browser/extension/src/core/`, and the release archives in `releases/`, were intentionally left untouched.

## 📦 Downloads & Checksums

Versioned distributable packages live in [`releases/`](releases/) and are served at
`https://promptveil-site.vercel.app/downloads/` (same artifacts, same hashes).
Canonical sums: [`releases/SHA256SUMS.txt`](releases/SHA256SUMS.txt).

| Package | Version | SHA-256 |
| --- | --- | --- |
| `promptveil-browser-guard-1.0.0.zip` | 1.0.0 (MV3) | `c86f381b46427f05eba73f713c02e2cdbbf9ed70fa59ab93e3e1999174915767` |
| `promptveil-agent-guard-1.0.0.zip` | 1.0.0 | `cf95b2d1248191d2ad4310d2a7f7997a160196926565e2a829410299fd6130ba` |

The hackathon additions did not modify these archives, checksums or the packaged guard copies.

## 🛠️ Installation

Both products are installed from the website's install sections (GUI / CLI tabs)
or with the commands below.

### Browser Guard — GUI

1. **Download** — click **Add to Browser** in the Install section (`promptveil-browser-guard-1.0.0.zip`).
2. **Verify** the SHA-256 above.
3. **Extract** — keep the inner `promptveil-browser-guard/` folder.
4. Open `chrome://extensions` → **Developer mode** → **Load unpacked** → select that folder.
5. **Pin** PromptVeil and open chatgpt.com: status shows *Protecting* with live
   Allow / Redact / Block counters; the network guard activates automatically
   while the Master switch is on (no manual arm step). Drag the bottom capsule
   to reposition it; click it to open the extension popup.

> Chrome Web Store: not published yet. No store listing link exists until an official listing goes live.

### Browser Guard — CLI (Windows PowerShell)

```powershell
# 1. Download
$dest = "$env:USERPROFILE\Downloads\promptveil-browser-guard.zip"
Invoke-WebRequest -Uri "https://promptveil-site.vercel.app/downloads/promptveil-browser-guard-1.0.0.zip" -OutFile $dest

# 2. Verify — compare with c86f381b46427f05eba73f713c02e2cdbbf9ed70fa59ab93e3e1999174915767
(Get-FileHash $dest -Algorithm SHA256).Hash

# 3. Extract
Expand-Archive $dest -DestinationPath "$env:USERPROFILE\Downloads\promptveil-browser-guard" -Force

# 4. Open chrome://extensions to complete the one-time unpacked load
Start-Process "chrome" "chrome://extensions"
```

**Limitations (accurate):** unpacked-extension loading is a browser UI action by
design — no browser installs a random folder from the command line; the CLI
covers download, verification and extraction. Minimum **Chrome 116** (MV3);
Chrome, Edge, Brave and Arc supported; **Firefox and Safari are not**. DOM
interception can be detected by pages (`isTrusted` on synthetic replays) and
the `change` path is racy by construction; the network guard is tab-scoped,
activates automatically while the Master switch is on (OFF pauses all guards;
ON resumes), shows a debugger infobar (cancelling suppresses re-attach for that
tab until navigation/reload or a Master switch cycle), and conflicts with
DevTools on the same tab (resumes automatically when DevTools closes). The
bottom capsule is draggable and clicking it opens the real extension popup
(`chrome.action.openPopup` on Chrome 127+; popup-window fallback on Chrome
116–126). Scans are local regex only (13 built-in rules); nothing is uploaded.

### Agent Guard — GUI

1. **Download** `promptveil-agent-guard-1.0.0.zip` and verify its SHA-256.
2. **Extract** into `<project>/.opencode/plugins/` — OpenCode loads plugin
   folders from `.opencode/plugins/` automatically on the next start.
3. **Restart OpenCode** in that project.
4. **Configure (optional):** create `<project>/.promptveil/policy.json` from the
   template in the web install section. Fields are validated field-by-field by
   the shared core; a malformed file falls back to safe defaults and is audited
   — it never fails open.
5. **Confirm:** after the first session, `<project>/.promptveil/audit.json`
   contains a `guard-loaded` lifecycle event, then redacted events (300-entry
   ring, secret-free).

### Agent Guard — CLI and verify

```powershell
# 1. Download
$dest = "$env:USERPROFILE\Downloads\promptveil-agent-guard.zip"
Invoke-WebRequest -Uri "https://promptveil-site.vercel.app/downloads/promptveil-agent-guard-1.0.0.zip" -OutFile $dest

# 2. Verify — compare with cf95b2d1248191d2ad4310d2a7f7997a160196926565e2a829410299fd6130ba
(Get-FileHash $dest -Algorithm SHA256).Hash

# 3. Extract
Expand-Archive $dest -DestinationPath "$env:USERPROFILE\Downloads\promptveil-agent-guard" -Force
# add to <project>/opencode.jsonc:
#   { "$schema": "https://opencode.ai/config.json",
#     "plugins": [ ".opencode/plugins/promptveil-agent-guard" ] }

# 4. Verify
opencode --version                 # OpenCode V2 (verified against 2.0.27)
Set-Location "$env:USERPROFILE\Downloads\promptveil-agent-guard"
node agent/tests/agent.test.mjs     # packaged test suite — no OpenCode process needed
Get-Content "<project>\.promptveil\audit.json"
```

**Compatibility:** OpenCode **V2** (hooks verified against `@opencode/plugin`
2.0.27 type shapes); Node 18+. The plugin requests **no permissions** and has
**zero npm dependencies**. **Limit:** only `permission.evaluate` can hard-deny;
every other hook is a transform hook — the guard cannot reject operations it
only rewrites. No OS sandboxing, no network egress control, no universal
subagent/tool coverage, no reversibility for vault tokens inside sessions.
Reading files the agent may read is not prevented (results are scrubbed on the
way back into context). Project-local policy can disable the guard — same trust
caveat as any project-local plugin.

## 🎯 Core Principles

| Principle | What it means |
|---|---|
| 🏠 **Local-first** | Designed to operate locally without requiring a mandatory cloud backend. |
| 🧠 **No mandatory ML** | Core protection does not depend on an external machine-learning service. |
| 🔑 **Secret-focused** | Prioritizes developer credentials and sensitive secrets. |
| 🎯 **Sink-aware** | Considers supported destinations when evaluating content. |
| 🔍 **Explainable** | Makes protection decisions understandable through rules and audit events. |
| 🧩 **Shared architecture** | One protection core serves multiple supported integrations. |

The AI advisory in the playground is optional and never part of enforcement; the deterministic core still works offline and without any model.

## 🏆 Hackathon Contributions vs Pre-existing Work

### Pre-existing PromptVeil v6 work (not created for this hackathon)

- The PromptVeil brand, visual language, 3D veil scene, and the existing website sections: Hero, Risk, Transformation, Architecture, Install, Decisions, Workflows, Evidence, Limitations and Signature footer.
- Browser Guard (Chrome MV3 extension) and Agent Guard (OpenCode plugin), including their packaged sources, release zips, download pages and SHA-256 checksums.
- The shared 13-rule secret detector, sink-aware policy engine, fail-closed handling, audit events and vault token support in the canonical core.
- Existing QA suites (`qa/functional-check.mjs` with 82 checks, `qa/install-check.mjs` with 27 checks) and the packaged guard test suites.

### Added for SLAY HACKS 2026

| Area | What was added |
| --- | --- |
| **Try PromptVeil playground** | New `#playground` section after the hero (`src/components/PlaygroundSection.tsx`, `src/styles/playground.css`) with three synthetic examples (ALLOW, REDACT, BLOCK), source-trust toggle, auto-scan and Ctrl/⌘+Enter scan, stale-result notice, live verdict and signal explanations, unchanged/sanitized/withheld output, and a separate AI advisory card. Supports dark/light themes, mobile layouts and reduced motion. |
| **Shared core extension** | New deterministic instruction-threat scanner `products/agent-guard/core/src/threat.js` with four rule families: `credential-exfiltration` (critical), `instruction-override` (high), `concealment` (high) and `role-hijack` (medium). It is negation-aware, resolves overlapping spans, carries no raw text in findings, and is gated by trust and policy. `policy.js` adds `decideContent()`, `filterThreats()` and the `malicious-instructions` reason; `config.js` adds `threatAction` (`block` / `off`) and `threatMinSeverity` (default `high`); `esm/index.mjs` exports `threat`. Callers that do not pass `threats` are unaffected. |
| **Server-side AI advisory** | `server/analyze.js` (deterministic recomputation, iterative re-redaction, fail-closed residual check, sequential provider chain with direct Google Gemini Interactions API → OpenRouter native free-model fallback → local Ollama locally; Vercel defaults to Gemini → OpenRouter and never attempts local Ollama; shared sanitized payload, shared chain deadline, strict response parsing, typed failure statuses with actual provider/model reporting, metadata-only logging, request body limits; legacy single OpenAI-compatible configuration preserved). Wired into Vite dev/preview through `vite.config.ts`, and into Vercel through `api/analyze.js` (passes `process.env` and `runtime: 'vercel'`) + `vercel.json` (`maxDuration: 30`). |
| **Client helpers** | `src/lib/playground/engine.js` (browser wrapper around the canonical core), `src/lib/playground/examples.ts` (synthetic payloads), `src/lib/playground/advisory.ts` (timeout-aware `/api/analyze` client that never throws and never fabricates results). |
| **Navigation & hero integration** | "Try PromptVeil" pill in the desktop navigation, mobile index link, hero primary CTA pointing to `#playground`, a playground preset in the 3D veil scene, and shifted `data-veil-section` indices for the existing sections (visible section headings were not renumbered). |
| **Tests & QA** | New `tests/deterministic.test.mjs` (10 tests) and `tests/ai-analysis.test.mjs` (24 tests, including mocked local and Vercel provider-order coverage, Vercel `process.env` handling and no-Ollama checks); new self-contained `qa/playground-check.mjs` (69 browser checks); 11 new tests in `products/agent-guard/core/tests/core.test.mjs` (40 → 51). |
| **Configuration & docs** | `.env.example`, gitignored `.env.local` for local Ollama use in this workspace, and this README update. |

**Not changed:** the packaged guard copies (`products/agent-guard/agent/plugin/core/`, `products/browser-guard/browser/extension/src/core/`), release zips and checksums, and `tools/package.mjs`. The packaged guards do not yet load the new instruction-threat scanner; it is currently used by the playground and server path.

## 🧪 Verification & Evaluation

PromptVeil includes automated tests, integration checks and a deterministic evaluation corpus.

The website presents selected results from the **frozen v6 evaluation artifacts**, including:

- Detection precision and recall.
- True positives, false positives and false negatives.
- Browser Guard and Agent Guard verification checks.
- Deterministic demonstration scenarios.

These results describe the evaluated version and test conditions. They are not universal detection guarantees or claims of production-wide security coverage.

For evaluation figures and methodology, visit the [pre-existing live website](https://promptveil-site.vercel.app/).

### Test results

| Suite | Result | Scope |
| --- | --- | --- |
| Shared core (`products/agent-guard/core/tests/core.test.mjs`) | **51 passed / 0 failed** | Canonical core, including 11 new instruction-threat/policy tests |
| Agent Guard mock-host (`products/agent-guard/agent/tests/agent.test.mjs`) | **29 passed / 0 failed** | Packaged Agent Guard (uses its own packaged core copy) |
| Browser Guard e2e (DOM + network, headless Chromium) | **52 pass / 0 fail / 1 partial** | Re-run here against the packaged v1.0.0 extension, which was left untouched |
| New playground tests (`npm test`) | **34 passed / 0 failed** | 10 deterministic + 24 mocked AI-server tests (legacy + local three-provider chain + Vercel Gemini → OpenRouter with no Ollama) |
| Playground browser QA (`npm run qa:playground`) | **69/69 passed** | Self-contained Playwright run with AI forced unconfigured |
| Website functional QA (`npm run qa`) | **82/82 passed** | Pre-existing suite re-run against the updated site |
| Install-section checks (`npm run qa:install`) | **27/27 passed** | Pre-existing suite re-run against the updated site |
| Lint (`npm run lint`) | **clean** | `oxlint src` |
| Production build (`npm run build`) | **succeeds** | `tsc -b && vite build`; only the pre-existing large-chunk warning for the 3D veil bundle |
| Prior live local advisory smoke test (legacy Ollama path) | clean → benign 99%, exposed key → benign 98–99%, hidden instructions → malicious 99% | Local Ollama `qwen2.5:3b` via the legacy single-provider config; cold first call ~28 s, warm runs ~7–9 s. The new Gemini/OpenRouter/chain path has not been live-tested yet |

Additional verification notes:

- All AI tests use a mocked fetch implementation; no test talks to a real model or reads real credentials. They cover the local default order Gemini → OpenRouter → Ollama, the Vercel default Gemini → OpenRouter with Ollama stripped from explicit orders, OpenRouter request shape (`model`, `models`, `route: 'fallback'`, Bearer auth, actual `.model` reporting), Gemini Interactions API shape (`x-goog-api-key`, `Api-Revision`, `store: false`, JSON schema, `model_output` parsing), Ollama request shape (no Authorization header), optional Gemini skip, sequential one-attempt fallback, shared sanitized payload across providers, bounded chain deadline, HTTP-200 error bodies, invalid schemas, total-failure `AI review is unavailable` with no fabricated analysis, and no raw-key/upstream-body leakage in requests, responses or logs.
- A test imports `api/analyze.js` and verifies that the Vercel handler reads `process.env`, defaults to Gemini → OpenRouter, ignores `ollama` in an explicit order, rejects legacy local endpoints, and returns `unconfigured` with no network call when no provider is configured.
- The local Ollama `qwen2.5:3b` path was exercised live through the legacy single-provider configuration in the earlier playground run. No OpenRouter or Gemini API keys were available in this workspace, so the direct Gemini `gemini-3.8-flash` path and the default OpenRouter model list have not been exercised live here; their request/response handling is covered by the mocked tests only until the launcher is run with real keys.
- The pre-existing `qa:functional-check.mjs` and `qa:install-check.mjs` suites were run with all AI env variables forced empty and a local `vite preview` on port 4173 so they stayed deterministic.

## 🔍 Scope & Limitations

PromptVeil is a focused protection layer, not a replacement for a complete security platform.

- It is **not** an operating-system sandbox or network firewall.
- It does not provide universal protection across every browser, AI tool or application.
- Browser coverage depends on supported browser interception paths.
- Agent Guard enforcement depends on the hooks and events the host application exposes. Some hooks transform content but cannot independently deny an operation.
- Encoded, split or otherwise transformed secrets may evade detection.
- File inspection is subject to supported formats and parsing limitations.
- Local-first operation does not eliminate the need for secure credential storage and good development practices.

Playground and hackathon-addition boundaries:

- **Pattern rules, not general prompt-injection detection.** The instruction-threat scanner is four deterministic regex rule families with negation handling. Obfuscated, encoded, split, non-English or novel injections can evade it. Under the playground policy only `high` and `critical` findings block by default, so a medium-only `role-hijack` match (for example "You are now in developer mode") stays below the BLOCK threshold.
- **Trust is user-asserted.** Marking text as "My own text" skips instruction-threat scanning entirely; secrets are still scanned and redacted. Do not mark untrusted third-party content as your own.
- **The packaged guards are unchanged.** Browser Guard and Agent Guard release zips still contain the pre-existing secret-only core; the instruction-threat policy is a canonical-core extension used by the playground and server path.
- **AI opinion is not enforcement.** The advisory can be wrong, can miss subtle hidden instructions, or can over-flag benign security text. It never changes the verdict. Small local models were noticeably less reliable than `qwen2.5:3b`.
- **Local model latency and limits.** Warm `qwen2.5:3b` advisories took roughly 6–9 s here and a cold first request took about 28 s. AI review is capped at 6,000 characters (marked with `[TRUNCATED BY PROMPTVEIL]`), and the Vercel function has a 30 s `maxDuration`.
- **Chain deadline is shared.** `PV_AI_TIMEOUT_MS` bounds the whole chain, so a hung provider can consume most or all of the remaining budget (Gemini is tried first and receives the full remaining time on a cold request). At most one attempt is made per provider; there are no retries or sleeps. If the budget runs out, later providers are skipped and reported that way. On Vercel the chain is only Gemini → OpenRouter; local Ollama is never attempted.
- **Free-model availability and rate limits.** The four default OpenRouter IDs were verified as free and available in the public catalog on 2026-12-26, but free models can be retired, renamed, overloaded or rate-limited at any time. OpenRouter's documented free tier is 20 requests/minute and either 50 requests/day (under 10 all-time credits) or 1,000/day (at least 10 credits); model fallback does not raise that account-wide cap. Update `PV_AI_OPENROUTER_MODELS` and keep only `:free` IDs to avoid paid fallback. `gemini-3.8-flash` free-tier availability and quotas depend on your Google AI Studio account. Without usable credentials or with all providers failing, the deterministic playground still works and the AI card states that AI review is unavailable.
- **Sanitized text is still sent when BLOCK wins.** With AI configured, the sanitized payload is reviewed even when the deterministic verdict is BLOCK. Output remains withheld so the blocked payload is neither echoed nor continued to an assistant.
- **Hosted provider availability (legacy mode).** `gpt-6-luna` remains the default model ID when legacy `PV_AI_MODEL` is unset and requires `PV_AI_API_KEY`. Confirm model access in your own provider account; if unavailable, set `PV_AI_MODEL` to a model you can call. Without configuration or without the serverless function, the deterministic playground still works and the AI card says so.
- **No storage.** The playground does not persist payloads or scan history. The site is not a chatbot, dashboard or runtime interceptor; the browser scan is scoped to the playground input and the Transform section's synthetic animation remains an illustrative front-end concept.

## 📌 Project Information

| Detail | Information |
|---|---|
| **Project** | PromptVeil |
| **Category** | Developer Security / AI Security |
| **Hackathon** | SLAY HACKS 2026 — Try PromptVeil playground + server-side AI advisory |
| **Architecture** | Shared Core + Browser and Agent Integrations + website playground/API |
| **Operating Approach** | Local-first; deterministic checks offline-capable |
| **Machine Learning** | Core enforcement needs no ML; optional AI advisory is separate and non-authoritative |
| **Primary Integrations** | Supported Browser Workflows, OpenCode |
| **Academic Context** | SIP Final Project |
| **Institution** | MITS Gwalior |

## 🔗 Connect & Explore

- 🌐 **Pre-existing Live Website:** [promptveil-site.vercel.app](https://promptveil-site.vercel.app/)
- 💻 **Source Code:** [github.com/Techproking06/PromptVeil](https://github.com/Techproking06/PromptVeil)
- 📦 **Releases:** [`releases/`](releases/) · **Install:** the website → *Install* (two product cards, GUI / CLI details)
- 👨‍💻 **GitHub Profile:** [Techproking06](https://github.com/Techproking06)
- 💼 **LinkedIn:** [Aditya Singh Tomar](https://www.linkedin.com/in/aditya-singh-tomar06)
- 𝕏 **X:** [@Techproking06](https://x.com/Techproking06)

## 🧩 Development

```text
products/agent-guard/core/   canonical shared core (config, detector, threat, policy, audit, vault)
products/browser-guard/      packaged Browser Guard (extension source = browser/extension)
products/agent-guard/        packaged Agent Guard (plugin = agent/plugin)
server/analyze.js            playground server handler + AI advisory + tests export surface
api/analyze.js               Vercel serverless entry for POST /api/analyze
tools/package.mjs            packs releases/ zips, SHA-256 sums, public/downloads/, src/lib/downloads.ts
src/                         the website (Vite + React + TypeScript)
src/components/PlaygroundSection.tsx   Try PromptVeil playground UI
src/lib/playground/          browser core wrapper, synthetic examples, advisory HTTP client
src/styles/playground.css    playground + nav pill styles
tests/                       deterministic.test.mjs + ai-analysis.test.mjs (Node test runner)
qa/                          functional, install and playground browser QA suites
```

```bash
npm install
npm run dev            # Vite dev server; serves POST /api/analyze via middleware
npm run build          # type-check + production build
npm run preview        # serve dist/ + POST /api/analyze (needed by qa / qa:install)
npm run lint           # oxlint src
npm test               # 34 playground deterministic + AI-server tests
npm run qa:playground  # 69 self-contained Playwright checks (needs `npm run build` first)
npm run qa             # 82 functional checks (needs preview on http://localhost:4173)
npm run qa:install     # 27 install-section checks (needs preview on http://localhost:4173)
node products/agent-guard/core/tests/core.test.mjs      # 51 shared-core tests
node products/agent-guard/agent/tests/agent.test.mjs    # 29 packaged Agent Guard tests
node products/browser-guard/browser/tests/run-tests.mjs # packaged Browser Guard e2e (v1.0.0)
```

Notes for running the checks locally:

- `npm run qa:playground` spawns its own `vite preview` on port 4179 with every AI variable forced empty, so it is deterministic even when `.env.local` configures Ollama or the provider chain.
- `qa/functional-check.mjs` and `qa/install-check.mjs` expect an already running preview on port 4173. If `.env.local` configures an AI provider, their `networkidle` page loads wait for AI advisory responses; for fast deterministic runs, start preview with the AI variables forced to empty strings (or temporarily move `.env.local`).
- **Isolation:** this workspace's `origin` remote was removed so nothing can accidentally push to the pre-existing repository. When publishing, create the new `PromptVeil-SlayHacks-2026` repository and add it as the new remote. Deploy with a new independent Vercel project linked to that repository; do not reuse the pre-existing `promptveil-site` project. No repository was created, committed, pushed or deployed as part of this work.
- Do **not** run `node tools/package.mjs` unless you intend to rebuild the release zips, download folder and hashes. It was not run for the hackathon changes; the published checksums above remain those of the pre-existing v1.0.0 packages.
- Playwright-based QA uses the installed Chrome channel (`channel: 'chrome'`).

The frozen original sources live outside this repository (`Actual PromptVeil Files/`,
V1–V6); `products/` carries the packaged working copies — rewritten originals never.

---

<p align="center">
  <strong>🛡️ PromptVeil</strong><br/>
  <em>Protect what should never leave your development environment.</em>
  <br/><br/>
  Built with a focus on practical developer security.
</p>
