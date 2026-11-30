/**
 * LocalCleanroom Core — 100% Client-Side PII Redactor & Pseudonymizer
 * Zero dependencies. Runs in Browser RAM or Node.js. MIT License.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.LocalCleanroom = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const PEM_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
  const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
  const SECRET_RE = /\b(sk-(?:ant-|proj-|live)?[A-Za-z0-9_-]{16,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})\b|https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+|https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+/g;
  const CONN_URI_RE = /\b((?:https?|ftps?|sftp|smtps?|ldaps?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s/@"']+:)(?!\[REDACTED_|\[SECRET_)([^@\s"']+)(@[^\s"'`]+)/gi;
  const BEARER_RE = /\b(Bearer\s+)([A-Za-z0-9._~+/-]{16,}=*)/g;
  const HTTP_HEADER_SECRET_RE = /^([ \t]*(?:X-Api-Key|X-Auth-Token|X-Access-Token|Proxy-Authorization|Cookie|Set-Cookie|Authorization)[ \t]*:[ \t]*)(?!Bearer\s+|\[(?:REDACTED_|(?:KEY|SECRET)_\d+\]))([^\s\r\n][^\r\n]{3,})$/gim;
  const URL_SECRET_RE = /([?&](?:token|api_key|apikey|secret|password|passwd|access_token|auth)=)([^&\s"'`]+)/gi;
  const ENV_SECRET_RE = /^([ \t]*(?:export[ \t]+)?[A-Za-z0-9_]*(?:SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|AUTH_TOKEN|ACCESS_TOKEN|CLIENT_SECRET|DB_PASS)[A-Za-z0-9_]*[ \t]*=[ \t]*)(["']?)(?!.*\[(?:REDACTED_|(?:KEY|SECRET|JWT|PRIVATE_KEY)_\d+\]))([^\s"'#\r\n]{4,})(\2)/gm;
  const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
  const CARD_RE = /\b\d(?:[ -]?\d){12,18}\b/g;
  const IPV4_RE = /(?<![A-Za-z0-9.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
  const IPV6_CANDIDATE_RE = /(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:\/\d{1,3})?(?![A-Za-z0-9:])/g;
  const PHONE_RE = /(?<![A-Za-z0-9_])(?:\+\d{1,3}[-.\s]?)?(?:\(\d{2,4}\)[-.\s]?|\d{2,4}[-.\s])\d{3,4}[-.\s]?\d{3,4}\b|(?<![A-Za-z0-9_])(?:\+\d{9,14}|0\d{8,10})\b/g;
  const DATE_LIKE_RE = /^\d{4}[-/]\d{1,2}[-/]\d{1,2}$/;
  const TW_ID_RE = /\b[A-Z][1289]\d{8}\b/g;
  const US_SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;

  function luhnValid(digits) {
    let total = 0;
    for (let i = digits.length - 1, alt = false; i >= 0; i--, alt = !alt) {
      let n = digits.charCodeAt(i) - 48;
      if (alt) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      total += n;
    }
    return total % 10 === 0;
  }

  function isLikelyCard(rawVal) {
    const digits = rawVal.replace(/\D/g, '');
    if (digits.length < 13 || digits.length > 19) return false;
    const hasSeparator = rawVal.includes('-') || rawVal.includes(' ');
    if (hasSeparator) {
      const groups = rawVal.match(/\d+/g) || [];
      return groups.length >= 3;
    }
    if (!['3', '4', '5', '6'].includes(digits[0])) return false;
    return luhnValid(digits);
  }

  function isLikelyIPv6(rawVal) {
    const addr = rawVal.split('/')[0];
    if (!addr.includes(':')) return false;
    const doubleColonParts = addr.split('::');
    if (doubleColonParts.length > 2) return false;
    if (doubleColonParts.length === 2) {
      const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
      const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
      if (left.length + right.length === 0 || left.length + right.length > 7) return false;
      return left.concat(right).every((g) => /^[0-9A-Fa-f]{1,4}$/.test(g));
    }
    const groups = addr.split(':');
    return groups.length === 8 && groups.every((g) => /^[0-9A-Fa-f]{1,4}$/.test(g));
  }

  function escapeRegExp(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function createTokenAssigner(consistent) {
    const maps = Object.create(null);
    const reverseMap = Object.create(null);
    function replace(category, value, fallback) {
      if (!consistent) return fallback;
      if (!maps[category]) maps[category] = new Map();
      const catMap = maps[category];
      if (!catMap.has(value)) {
        const tok = `[${category}_${catMap.size + 1}]`;
        catMap.set(value, tok);
        reverseMap[tok] = value;
      }
      return catMap.get(value);
    }
    return { replace, reverseMap };
  }

  function restoreText(maskedText, reverseMap) {
    const input = String(maskedText || '');
    if (!reverseMap || typeof reverseMap !== 'object') return input;
    const keys = Object.keys(reverseMap).sort((a, b) => b.length - a.length);
    if (keys.length === 0) return input;
    const re = new RegExp(keys.map(escapeRegExp).join('|'), 'g');
    return input.replace(re, (tok) => (Object.prototype.hasOwnProperty.call(reverseMap, tok) ? reverseMap[tok] : tok));
  }

  function sanitizeText(input, options) {
    const opts = Object.assign(
      {
        dedup: true,
        trim: true,
        consistent: false,
        maskEmail: true,
        maskPhone: true,
        maskCard: true,
        maskSecrets: true,
        maskIp: true,
        maskIds: true,
        customTerms: [],
      },
      options || {}
    );

    const stats = {
      rows: 0,
      deduped: 0,
      emails: 0,
      phones: 0,
      cards: 0,
      secrets: 0,
      ips: 0,
      ids: 0,
      custom: 0,
    };

    let lines = String(input || '').replace(/\r\n/g, '\n').split('\n');

    if (opts.trim) {
      lines = lines.map((l) => l.trim()).filter((l) => l.length > 0);
    }

    if (opts.dedup) {
      const seen = new Set();
      const unique = [];
      for (const line of lines) {
        if (seen.has(line)) {
          stats.deduped += 1;
        } else {
          seen.add(line);
          unique.push(line);
        }
      }
      lines = unique;
    }

    stats.rows = lines.length;
    let out = lines.join('\n');
    const assigner = createTokenAssigner(Boolean(opts.consistent));
    const token = assigner.replace;

    if (opts.maskSecrets) {
      out = out.replace(PEM_KEY_RE, (m) => {
        stats.secrets += 1;
        return token('PRIVATE_KEY', m, '[REDACTED_PRIVATE_KEY]');
      });
      out = out.replace(JWT_RE, (m) => {
        stats.secrets += 1;
        return token('JWT', m, '[REDACTED_KEY]');
      });
      out = out.replace(SECRET_RE, (m) => {
        stats.secrets += 1;
        return token('KEY', m, '[REDACTED_KEY]');
      });
      out = out.replace(CONN_URI_RE, (_, prefix, secret, suffix) => {
        stats.secrets += 1;
        return prefix + token('SECRET', secret, '[REDACTED_SECRET]') + suffix;
      });
      out = out.replace(BEARER_RE, (_, prefix, secret) => {
        stats.secrets += 1;
        return prefix + token('KEY', secret, '[REDACTED_KEY]');
      });
      out = out.replace(HTTP_HEADER_SECRET_RE, (_, prefix, secret) => {
        stats.secrets += 1;
        return prefix + token('SECRET', secret.trim(), '[REDACTED_SECRET]');
      });
      out = out.replace(URL_SECRET_RE, (_, prefix, secret) => {
        stats.secrets += 1;
        return prefix + token('SECRET', secret, '[REDACTED_SECRET]');
      });
      out = out.replace(ENV_SECRET_RE, (_, prefix, quote, secret, endQuote) => {
        stats.secrets += 1;
        return prefix + quote + token('SECRET', secret, '[REDACTED_SECRET]') + endQuote;
      });
    }

    if (opts.maskEmail) {
      out = out.replace(EMAIL_RE, (m) => {
        stats.emails += 1;
        return token('EMAIL', m, '[REDACTED_EMAIL]');
      });
    }

    if (opts.maskCard) {
      out = out.replace(CARD_RE, (m) => {
        if (!isLikelyCard(m)) return m;
        stats.cards += 1;
        return token('CARD', m, '[REDACTED_CARD]');
      });
    }

    if (opts.maskIds) {
      out = out.replace(US_SSN_RE, (m) => {
        stats.ids += 1;
        return token('ID', m, '[REDACTED_ID]');
      });
      out = out.replace(TW_ID_RE, (m) => {
        stats.ids += 1;
        return token('ID', m, '[REDACTED_ID]');
      });
    }

    if (opts.maskIp) {
      out = out.replace(IPV4_RE, (m) => {
        stats.ips += 1;
        return token('IP', m, '[REDACTED_IP]');
      });
      out = out.replace(IPV6_CANDIDATE_RE, (m) => {
        if (!isLikelyIPv6(m)) return m;
        stats.ips += 1;
        return token('IP', m, '[REDACTED_IP]');
      });
    }

    if (opts.maskPhone) {
      out = out.replace(PHONE_RE, (m) => {
        if (DATE_LIKE_RE.test(m)) return m;
        const digits = m.replace(/\D/g, '');
        if (digits.length < 8 || digits.length > 15) return m;
        stats.phones += 1;
        return token('PHONE', m, '[REDACTED_PHONE]');
      });
    }

    const rawTerms = Array.isArray(opts.customTerms)
      ? opts.customTerms
      : String(opts.customTerms || '').split(',');
    const terms = rawTerms
      .map((t) => t.trim())
      .filter((t) => t.length > 0)
      .sort((a, b) => b.length - a.length);

    if (terms.length > 0) {
      const customRe = new RegExp(terms.map(escapeRegExp).join('|'), 'gi');
      out = out.replace(customRe, (m) => {
        stats.custom += 1;
        return token('CUSTOM', m.toLowerCase(), '[REDACTED_CUSTOM]');
      });
    }

    return {
      out: out ? out + '\n' : '',
      stats,
      reverseMap: assigner.reverseMap,
    };
  }

  return { sanitizeText, restoreText, luhnValid, isLikelyCard, isLikelyIPv6 };
});
