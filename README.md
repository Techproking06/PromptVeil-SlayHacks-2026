# 🛡️ PromptVeil

<p align="center">
  <img src="public/pv-logo.png" alt="PromptVeil Logo" width="130" />
</p>

<h3 align="center">Let AI Read Your Code, Not Your Credentials.</h3>

<p align="center">
  A security layer for safer AI-assisted development.
  <br />
  Detect sensitive information. Handle risky content. Stay in control.
</p>

<p align="center">
  <strong>SLAY HACKS 2026 · Hackathon Submission</strong>
</p>

---

## ⚡ Why PromptVeil?

AI coding tools make development faster. But sharing code, prompts, files and terminal context can also expose things that should remain private.

An API key. A database password. An access token.

One accidental paste can expose a sensitive credential.

**PromptVeil adds a security layer between your development workflow and supported AI tools.**

It checks content, applies security rules and decides what should happen before a supported operation continues.

---

## 🔍 How PromptVeil Works

Three possible decisions. One shared security approach.

| Decision | What happens |
|:---:|---|
| 🟢 **ALLOW** | Safe content continues unchanged. |
| 🟣 **REDACT** | Sensitive values are replaced with safe placeholders. |
| 🔴 **BLOCK** | The operation is stopped when policy requires it. |

### The security flow

```mermaid
flowchart TD
    A["Developer input"] --> B["PromptVeil inspection"]
    B --> C["Detection + security policy"]
    C --> D{"Decision"}
    D -->|"Safe"| E["🟢 ALLOW"]
    D -->|"Sensitive"| F["🟣 REDACT"]
    D -->|"Blocked by policy"| G["🔴 BLOCK"]
    F --> H["Sanitized content"]
    E --> I["Continue supported workflow"]
    H --> I
    G --> J["Stop operation"]
    
    style E fill:#145c46,color:#fff,stroke:#58d6b1
    style F fill:#493477,color:#fff,stroke:#a78bfa
    style G fill:#6b2938,color:#fff,stroke:#ff718d
```

---

## ✨ What Can It Do?

### 1. Protect sensitive information

- Detect API keys, tokens and other common credentials.
- Replace detected secrets with safe placeholders.
- Apply security policies to supported operations.
- Use fail-closed handling where configured.
- Keep audit events focused on security decisions rather than exposing secret values.

### 2. Browser Guard

A browser extension designed to inspect supported browser-based AI workflows and help prevent accidental secret exposure.

### 3. Agent Guard

An OpenCode integration that applies security checks to supported agent workflows, including relevant prompts and tool interactions.

### 4. Interactive Security Playground

A place to understand how PromptVeil makes security decisions.

Try different examples and see whether the content is allowed, redacted or blocked.

### 5. Instruction-Threat Detection

The SLAY HACKS edition introduces deterministic checks for selected suspicious instruction patterns.

It helps demonstrate how potentially unsafe instructions can be identified without depending entirely on an AI model.

### 6. Optional AI Advisory

An additional analysis layer using supported AI providers.

The AI advisory can explain or assess suspicious content, but it does **not** replace or override the deterministic security decision.

---

## 🧩 The Architecture

PromptVeil is built around a shared security core.

```mermaid
flowchart TB
    subgraph Integrations["Supported Integrations"]
        A["Browser Guard"]
        B["Agent Guard"]
        C["Security Playground"]
    end

    subgraph Core["Shared Security Core"]
        D["Secret Detection"]
        E["Instruction-Threat Rules"]
        F["Policy Engine"]
        G["ALLOW / REDACT / BLOCK"]
    end

    subgraph Advisory["Optional Advisory Layer"]
        H["Server-side Re-check"]
        I["AI Provider"]
        J["Explanation / Advisory"]
    end

    A --> D
    B --> D
    C --> D
    C --> E
    D --> F
    E --> F
    F --> G
    C -. "Optional analysis" .-> H
    H --> I
    I --> J
    J -. "Cannot override verdict" .-> G

    style Core fill:#171827,stroke:#8065e8,color:#fff
    style Advisory fill:#10252b,stroke:#68dceb,color:#fff
```

**The important distinction:** deterministic security rules make the actual decision. AI is an optional advisory layer, not the security authority.

---

## 🚀 What's New in the SLAY HACKS Edition?

PromptVeil already had a security foundation before this hackathon. This submission extends that work rather than presenting the entire project as newly built.

| Existing PromptVeil foundation | Added for SLAY HACKS 2026 |
|---|---|
| Browser Guard | Interactive Security Playground |
| OpenCode Agent Guard | Deterministic instruction-threat detection |
| Shared secret-detection core | Server-side AI advisory |
| Security policies and redaction | Dedicated hackathon repository |
| Audit and fail-closed handling | Separate deployment configuration |

**A note on scope:** the new instruction-threat scanner is used by the playground/server path. It has not been added to the packaged Browser Guard and Agent Guard releases.

The original project remains available separately:

[Original PromptVeil Repository](https://github.com/Techproking06/PromptVeil)

---

## 🛠️ Built With

<p align="center">
  <img src="https://skillicons.dev/icons?i=js,ts,react,vite,nodejs" alt="JavaScript, TypeScript, React, Vite and Node.js" />
</p>

- **Frontend:** React, TypeScript and Vite
- **Runtime:** Node.js
- **Animation and visuals:** GSAP and Three.js
- **AI advisory:** Google Gemini and OpenRouter
- **Local development fallback:** Ollama

---

## 💻 Run Locally

### Requirements

- Node.js
- npm

### Installation

```bash
git clone https://github.com/Techproking06/PromptVeil-SlayHacks-2026.git

cd PromptVeil-SlayHacks-2026

npm install

npm run dev
```

Open the local URL shown in your terminal.

### Optional AI Configuration

The deterministic playground does not require an AI API key.

To enable AI advisory, configure the supported server-side provider settings using `.env.example`.

Never commit real API keys or credentials.

---

## 🧪 Testing

Run the project's available checks:

```bash
npm test
npm run lint
npm run build
npm run qa:playground
npm run qa
npm run qa:install
```

These cover deterministic behaviour, AI analysis, playground checks, functional checks and installation checks.

---

## ⚠️ Limitations & Honest Scope

Security tools should be clear about what they cannot guarantee.

- PromptVeil supports specific browser and OpenCode workflows, not every AI application.
- Pattern-based detection can miss unfamiliar, encoded, split or obfuscated secrets.
- Instruction-threat detection covers selected patterns; it is not universal prompt-injection protection.
- AI advisory may produce incorrect assessments.
- PromptVeil does not provide operating-system sandboxing or network-level egress control.
- A successful security check does not guarantee that all sensitive information has been detected.

PromptVeil is intended as an additional layer of protection, not a replacement for secure development practices.

---

## 🎯 Project Details

| | |
|---|---|
| Project | PromptVeil |
| Event | SLAY HACKS 2026 |
| Focus | AI Security & Developer Security |
| Submission | Independent hackathon edition |
| Developer | Techproking06 |

---

## 🔗 Links

- **Hackathon Repository:** [PromptVeil — SLAY HACKS 2026](https://github.com/Techproking06/PromptVeil-SlayHacks-2026)
- **Original Project:** [PromptVeil](https://github.com/Techproking06/PromptVeil)
- **Developer:** [GitHub Profile](https://github.com/Techproking06)
- **LinkedIn:** [Aditya Singh Tomar](https://www.linkedin.com/in/aditya-singh-tomar06)

---

<p align="center">
  <h3>🛡️ PromptVeil</h3>
  <strong>Let AI Read Your Code, Not Your Credentials.</strong>
  <br />
  <sub>Built for safer AI-assisted development.</sub>
</p>
