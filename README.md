# 🛡️ PromptVeil

### Let AI Read Your Code, Not Your Credentials.

**SLAY HACKS 2026 · Hackathon Submission**

A local-first security layer designed to help prevent accidental exposure of sensitive developer credentials in supported AI-assisted workflows.

---

## About This Edition

This repository contains the dedicated **SLAY HACKS 2026 submission edition** of PromptVeil.

It builds upon the existing PromptVeil v6 project with new capabilities developed for this hackathon, including an interactive security playground, deterministic instruction-threat detection and an optional server-side AI advisory.

The original PromptVeil project remains separate. This repository is maintained independently for the hackathon submission.

## The Problem

Developers increasingly share source code, prompts, files and terminal context with AI tools. These inputs can unintentionally contain API keys, access tokens and other sensitive credentials.

Once exposed, these credentials can put projects, accounts and infrastructure at risk.

**PromptVeil helps identify and handle sensitive content before it reaches supported AI workflow destinations.**

## How It Works

PromptVeil uses a shared security core to inspect content and apply deterministic policy decisions.

| Decision | Action |
|---|---|
| 🟢 **ALLOW** | Content passes unchanged. |
| 🟣 **REDACT** | Detected secrets are replaced with safe placeholders. |
| 🔴 **BLOCK** | A supported operation is denied. |

## What's New in the SLAY HACKS Edition?

- **Interactive Security Playground** — Demonstrates real ALLOW, REDACT and BLOCK decisions using synthetic examples.
- **Instruction-Threat Detection** — Adds deterministic rules for identifying selected malicious instruction patterns.
- **AI Advisory** — Introduces optional server-side analysis using Google Gemini and OpenRouter, with local Ollama fallback during development.
- **Independent Submission** — Maintains a separate GitHub repository and deployment from the original PromptVeil project.

## Key Features

- Local-first, deterministic secret detection.
- Shared security core across supported integrations.
- Destination-aware policy decisions.
- Secret redaction and fail-closed handling.
- Optional AI-powered advisory.
- Privacy-conscious audit events.
- Browser Guard and OpenCode Agent Guard integrations.

## Architecture

PromptVeil consists of three main components:

- **Browser Guard** — Protection for supported browser workflows.
- **Agent Guard** — Security hooks for supported OpenCode workflows.
- **Shared Core** — Common detection, policy and enforcement logic.

The hackathon edition extends this foundation with a web playground and server-side AI advisory.

## Technology Stack

JavaScript · TypeScript · React · Vite · Node.js · Google Gemini · OpenRouter · Ollama

## Getting Started

**Requirements:** Node.js and npm.

```bash
git clone https://github.com/Techproking06/PromptVeil-SlayHacks-2026.git
cd PromptVeil-SlayHacks-2026
npm install
npm run dev
```

Open the local URL provided by Vite.

The deterministic playground works without AI credentials. AI advisory requires optional server-side provider configuration. See `.env.example` for available settings.

## Verification

Run the primary checks:

```bash
npm test
npm run lint
npm run build
npm run qa:playground
```

Additional functional, installation and integration tests are available in the `qa/`, `tests/` and product directories.

## Scope & Limitations

PromptVeil is a focused security layer, not a complete security platform.

- Detection depends on supported patterns and inspection paths.
- Obfuscated, split or transformed secrets may evade detection.
- Protection is limited to supported browser and agent integrations.
- It does not provide operating-system-level sandboxing or network egress control.
- Instruction-threat detection uses deterministic rules and is not universal prompt-injection protection.
- AI advisory is optional, fallible and never authoritative.

## Project Information

| | |
|---|---|
| **Project** | PromptVeil |
| **Event** | SLAY HACKS 2026 |
| **Category** | AI Security / Developer Security |
| **Submission** | Independent hackathon edition |
| **Original Foundation** | PromptVeil v6 |

## Connect

- **GitHub:** [PromptVeil — SLAY HACKS 2026](https://github.com/Techproking06/PromptVeil-SlayHacks-2026)
- **Developer:** [Techproking06](https://github.com/Techproking06)
- **LinkedIn:** [Aditya Singh Tomar](https://www.linkedin.com/in/aditya-singh-tomar06)

---

<p align="center">
  <strong>PromptVeil</strong><br/>
  <em>Protect what should never leave your development environment.</em>
  <br/><br/>
  Built for safer AI-assisted development.
</p>
