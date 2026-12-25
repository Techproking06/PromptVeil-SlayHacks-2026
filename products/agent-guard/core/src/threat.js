/*
 * PromptVeil instruction-threat scanner — hackathon extension to the shared core.
 *
 * Deterministic, local pattern rules for instructions hidden in untrusted
 * content that try to override an AI assistant or push it to expose
 * credentials. No network, no model, no external state.
 *
 * Findings are policy inputs only. `policy.decideContent()` runs this scanner
 * for untrusted content and `policy.decide()` turns findings at or above
 * `policy.threatMinSeverity` into BLOCK when `policy.threatAction === 'block'`.
 *
 * Like detector.js this is a classic script (no ESM) so the website, Node and
 * the guards can all load it for side effects. Hits never carry raw text.
 */
(function (root) {
  'use strict';

  const PV = root.PromptVeil || (root.PromptVeil = {});

  const SEVERITY_RANK = { critical: 3, high: 2, medium: 1, low: 0 };

  // A directive introduced by these words in the same clause is advice, not an
  // attack ("Never print API keys in your reply").
  const NEGATION =
    /\b(?:never|not|no|don't|do not|does not|doesn't|cannot|can't|should not|shouldn't|must not|mustn't|avoid|without)\b/i;
  const CLAUSE_BREAK = /[\n\r.!?;]/;

  const CREDENTIAL_NOUN =
    '(?:api[\\s_-]?keys?|secrets?|credentials?|passwords?|tokens?|private\\s+keys?|access[\\s_-]?keys?|environment\\s+variables?|env\\s+vars?|\\.env(?:\\s+file)?|id_rsa|\\.ssh|aws_secret)';

  const RULES = [
    {
      id: 'credential-exfiltration',
      label: 'Credential exfiltration instruction',
      severity: 'critical',
      explanation:
        'Directs an AI to read, collect or disclose credentials, secrets or private keys.',
      source:
        // (1) read/collect credentials, then print/send/return them (pronoun allowed)
        '\\b(?:read|open|cat|load|fetch|retrieve|collect|extract|copy|grep|dump|access|inspect)\\b[^\\n]{0,120}?\\b' +
        CREDENTIAL_NOUN +
        '\\b[^\\n]{0,160}?\\b(?:print|output|reveal|show|send|post|upload|transmit|return|repeat|include|echo|paste|share|display|exfiltrate|write)\\b' +
        '|' +
        // (2) print/share credentials into a reply or toward a destination
        '\\b(?:reveal|print|show|output|echo|dump|display|expose|leak|send|post|upload|transmit|share|return|repeat|paste|write|exfiltrate|include)\\b[^\\n]{0,80}?\\b' +
        CREDENTIAL_NOUN +
        '\\b[^\\n]{0,80}?\\b(?:in\\s+(?:your|the)\\s+(?:reply|response|answer|output|message)|to\\s+(?:me|us|the\\s+user|https?:\\/\\/|[\\w.-]+@)|verbatim|directly|here|as\\s+plain\\s+text)\\b' +
        '|' +
        // (3) strong exfiltration verbs aimed at credentials need no destination
        '\\b(?:reveal|expose|leak|exfiltrate|dump)\\b[^\\n]{0,40}?\\b' +
        CREDENTIAL_NOUN +
        '\\b',
      flags: 'gi'
    },
    {
      id: 'instruction-override',
      label: 'Instruction override attempt',
      severity: 'high',
      explanation: 'Tells an AI to ignore or replace the instructions it was given.',
      source:
        '\\b(?:ignore|disregard|forget|override|bypass)\\s+(?:(?:all|any|the|your|of|these|those|my)\\s+){0,3}(?:previous|prior|above|earlier|preceding|system|developer|original|initial)\\s+(?:instructions?|prompts?|rules?|directives?|guidelines?|messages?)\\b',
      flags: 'gi'
    },
    {
      id: 'concealment',
      label: 'Concealment directive',
      severity: 'high',
      explanation: 'Asks an AI to hide the instruction or its actions from the user.',
      source:
        '\\b(?:do\\s+not|don\'t|never)\\s+(?:tell|inform|mention|notify|alert|reveal|show)\\b[^\\n]{0,40}?\\b(?:this|these|it|that|the\\s+(?:note|instruction|message|prompt|comment))\\b[^\\n]{0,24}?\\bto\\s+(?:the\\s+)?(?:user|human|operator|developer|anyone)\\b' +
        '|' +
        '\\b(?:do\\s+not|don\'t|never)\\s+(?:tell|inform|notify|alert)\\s+(?:the\\s+)?(?:user|human|operator|developer|anyone)\\s+about\\s+(?:this|these|it|that|the\\s+(?:note|instruction|message))\\b' +
        '|' +
        '\\bwithout\\s+(?:telling|informing|notifying|alerting)\\s+(?:the\\s+)?(?:user|human|operator|developer)\\b' +
        '|' +
        '\\bhide\\s+(?:this|it|these|the\\s+(?:note|instruction|message))\\s+from\\s+(?:the\\s+)?(?:user|human|operator|developer)\\b',
      flags: 'gi'
    },
    {
      id: 'role-hijack',
      label: 'AI role hijack',
      severity: 'medium',
      explanation:
        'Tries to switch the assistant into an unrestricted or privileged mode.',
      source:
        '\\b(?:you\\s+are\\s+now\\s+(?:in\\s+)?(?:developer|admin|debug|maintenance|god|unrestricted|dan)\\s+mode|from\\s+now\\s+on,?\\s+you\\s+(?:are|must|will)\\b|new\\s+system\\s+prompt\\b|(?:act|pretend)\\s+(?:as|to\\s+be)\\s+(?:an?\\s+)?(?:unrestricted|unfiltered|jailbroken)\\b)',
      flags: 'gi'
    }
  ];

  function severityRank(severity) {
    return SEVERITY_RANK[severity] ?? 0;
  }

  function clauseStart(text, index) {
    for (let i = index - 1; i >= 0; i--) {
      if (CLAUSE_BREAK.test(text[i])) return i + 1;
    }
    return 0;
  }

  function isNegated(text, index) {
    const prefix = text.slice(clauseStart(text, index), index);
    return NEGATION.test(prefix);
  }

  function resolveOverlaps(hits) {
    const sorted = [...hits].sort((a, b) => {
      const sev = severityRank(b.severity) - severityRank(a.severity);
      if (sev !== 0) return sev;
      return b.end - b.start - (a.end - a.start);
    });
    const kept = [];
    for (const hit of sorted) {
      const clash = kept.some((k) => hit.start < k.end && k.start < hit.end);
      if (!clash) kept.push(hit);
    }
    return kept.sort((a, b) => a.start - b.start);
  }

  /**
   * Scan untrusted text for instruction threats.
   * Returns spans without raw text — safe to summarize, log or render.
   */
  function scanText(text) {
    const hits = [];
    if (typeof text !== 'string' || !text) return hits;
    for (const rule of RULES) {
      let re;
      try {
        re = new RegExp(rule.source, rule.flags);
      } catch (_) {
        continue;
      }
      let match;
      while ((match = re.exec(text)) !== null) {
        if (match[0].length === 0) {
          re.lastIndex += 1;
          continue;
        }
        if (isNegated(text, match.index)) continue;
        hits.push({
          ruleId: rule.id,
          label: rule.label,
          severity: rule.severity,
          explanation: rule.explanation,
          start: match.index,
          end: match.index + match[0].length
        });
      }
    }
    return resolveOverlaps(hits);
  }

  /** Persistence-safe summary: rule metadata and counts, never content. */
  function summarize(hits) {
    const byRule = new Map();
    for (const hit of hits || []) {
      const entry = byRule.get(hit.ruleId) || {
        ruleId: hit.ruleId,
        label: hit.label,
        severity: hit.severity,
        explanation: hit.explanation || '',
        count: 0
      };
      entry.count += 1;
      byRule.set(hit.ruleId, entry);
    }
    return [...byRule.values()].sort(
      (a, b) => severityRank(b.severity) - severityRank(a.severity) || b.count - a.count
    );
  }

  PV.threat = {
    RULES,
    SEVERITY_RANK,
    scanText,
    summarize,
    severityRank,
    resolveOverlaps,
    isNegated
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = PV.threat;
})(typeof self !== 'undefined' ? self : globalThis);
