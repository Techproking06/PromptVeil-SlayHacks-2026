/*
 * PromptVeil shared policy.
 *
 * The single place where a detection result becomes an action. Both guards call
 * into this module; no guard re-implements "should I block this?".
 *
 * Inputs are normalised: a list of hits (raw spans), whether the payload was
 * inspectable at all, and the surface that produced it. Outputs are one of
 * allow / redact / block plus a machine-readable reason.
 */
(function (root) {
  'use strict';

  const PV = root.PromptVeil || (root.PromptVeil = {});

  const ACTIONS = Object.freeze({ ALLOW: 'allow', REDACT: 'redact', BLOCK: 'block' });

  const REASONS = Object.freeze({
    CLEAN: 'clean',
    SENSITIVE: 'sensitive-content',
    MALICIOUS_INSTRUCTIONS: 'malicious-instructions',
    NOT_INSPECTABLE: 'not-inspectable',
    UNINSPECTABLE_ALLOWED: 'uninspectable-allowed'
  });

  // Surfaces that can produce a replacement payload and therefore may honour
  // `sensitiveAction: 'redact'`. Enforcement-only surfaces must block.
  const REDACTABLE_SURFACES = new Set([
    'browser.dom.file',
    'browser.dom.text',
    'agent.prompt',
    'agent.context',
    'agent.tool.result'
  ]);

  function rank(severity) {
    return PV.detector ? PV.detector.severityRank(severity) : 0;
  }

  function minRank(config) {
    const min = config && config.policy ? config.policy.minSeverity : 'low';
    return rank(min);
  }

  /** Drop hits below the configured severity floor. */
  function filterHits(hits, config) {
    if (!Array.isArray(hits) || !hits.length) return [];
    const floor = minRank(config);
    if (floor <= 0) return hits;
    return hits.filter((hit) => rank(hit.severity) >= floor);
  }

  /**
   * Drop instruction-threat findings below the threat severity floor.
   * Only consulted when the caller supplies `threats` (from threat.scanText
   * or policy.decideContent); existing callers are unaffected.
   */
  function filterThreats(threats, config) {
    if (!Array.isArray(threats) || !threats.length) return [];
    const min = config && config.policy ? config.policy.threatMinSeverity : 'high';
    const floor = rank(min || 'high');
    return threats.filter((threat) => rank(threat.severity) >= floor);
  }

  /**
   * Decide a single payload.
   *
   * @param {object} input
   * @param {Array}  input.hits        raw hits from detector.scanText
   * @param {boolean} [input.inspectable=true] false when content could not be read
   * @param {string} input.surface     e.g. 'browser.dom.file', 'agent.context'
   * @param {object} input.config      normalised config
   * @param {boolean} [input.canRedact] override the surface capability check
   */
  function decide(input) {
    const { hits, threats, inspectable, surface, config, canRedact } = input || {};
    const kept = filterHits(hits, config);
    const keptThreats = filterThreats(threats, config);
    const mayRedact =
      typeof canRedact === 'boolean' ? canRedact : REDACTABLE_SURFACES.has(surface);

    // Instruction threats are evaluated first: a hard block wins over a
    // redaction because the payload must not continue in any form.
    const threatPolicyOn = !!config && !!config.policy && config.policy.threatAction === 'block';
    if (threatPolicyOn && keptThreats.length > 0) {
      return {
        action: ACTIONS.BLOCK,
        reason: REASONS.MALICIOUS_INSTRUCTIONS,
        hardBlock: true,
        hits: kept,
        threats: keptThreats
      };
    }

    if (kept.length > 0) {
      const wantsRedact =
        !!config && config.policy && config.policy.sensitiveAction === 'redact' && mayRedact;
      return {
        action: wantsRedact ? ACTIONS.REDACT : ACTIONS.BLOCK,
        reason: REASONS.SENSITIVE,
        hardBlock: true,
        hits: kept,
        threats: keptThreats
      };
    }

    const wasInspected = inspectable !== false;
    if (!wasInspected) {
      const failClosed = !config || config.failClosed !== false;
      return {
        action: failClosed ? ACTIONS.BLOCK : ACTIONS.ALLOW,
        reason: failClosed ? REASONS.NOT_INSPECTABLE : REASONS.UNINSPECTABLE_ALLOWED,
        hardBlock: failClosed,
        hits: [],
        threats: keptThreats
      };
    }

    return {
      action: ACTIONS.ALLOW,
      reason: REASONS.CLEAN,
      hardBlock: false,
      hits: [],
      threats: keptThreats
    };
  }

  /**
   * Decide a batch of file verdicts (one selection can hold several files).
   * One sensitive file blocks the whole batch: partial forwarding is a leak.
   */
  function decideFiles(verdicts, surface, config) {
    const list = Array.isArray(verdicts) ? verdicts : [];
    const anyHits = list.some((v) => filterHits(v && v.hits, config).length > 0);
    const anyUninspectable = list.some((v) => v && v.inspectable === false);

    if (anyHits) {
      const mayRedact = REDACTABLE_SURFACES.has(surface);
      const wantsRedact =
        !!config && config.policy && config.policy.sensitiveAction === 'redact' && mayRedact;
      return {
        action: wantsRedact ? ACTIONS.REDACT : ACTIONS.BLOCK,
        reason: REASONS.SENSITIVE,
        hardBlock: true
      };
    }

    if (anyUninspectable) {
      const failClosed = !config || config.failClosed !== false;
      return {
        action: failClosed ? ACTIONS.BLOCK : ACTIONS.ALLOW,
        reason: failClosed ? REASONS.NOT_INSPECTABLE : REASONS.UNINSPECTABLE_ALLOWED,
        hardBlock: failClosed
      };
    }

    return { action: ACTIONS.ALLOW, reason: REASONS.CLEAN, hardBlock: false };
  }

  /** Decide a text payload that is always fully inspectable once decoded. */
  function decideText(text, surface, config) {
    const hits = PV.detector ? PV.detector.scanText(String(text || ''), config) : [];
    return decide({ hits, inspectable: true, surface, config });
  }

  /**
   * Decide a text payload that may carry both secrets and prompt-injection
   * instructions. Instruction threats are only scanned for untrusted content
   * (anything not explicitly marked `trust: 'trusted'`); secrets are always
   * scanned. The decision itself is made by decide() above.
   */
  function decideContent(input) {
    const { text, trust, surface, config } = input || {};
    const body = String(text || '');
    const hits = PV.detector ? PV.detector.scanText(body, config) : [];
    const threats =
      PV.threat && trust !== 'trusted' ? PV.threat.scanText(body, config) : [];
    return decide({ hits, threats, inspectable: true, surface, config });
  }

  /** Persistence-safe view of a decision. */
  function describe(decision) {
    const out = {
      action: decision.action,
      reason: decision.reason,
      enforced: !!decision.hardBlock
    };
    if (Array.isArray(decision.hits) && decision.hits.length) {
      out.rules = PV.detector.summarize(decision.hits);
    }
    if (Array.isArray(decision.threats) && decision.threats.length && PV.threat) {
      out.threats = PV.threat.summarize(decision.threats);
    }
    return out;
  }

  PV.policy = {
    ACTIONS,
    REASONS,
    REDACTABLE_SURFACES,
    filterHits,
    filterThreats,
    decide,
    decideFiles,
    decideText,
    decideContent,
    describe
  };
})(typeof self !== 'undefined' ? self : globalThis);
