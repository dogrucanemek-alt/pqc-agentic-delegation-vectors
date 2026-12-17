// Verifier for draft-durga-pquip-pqc-agentic-delegation-02 (Sections 4.1-4.4 and 5).
// Reads one CONFORMANCE.md §1.1 input as JSON on stdin. Prints {"verdict","code"}.
// Node built-in crypto only. Own JSON parser (duplicate members) and own JCS.

import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';

const CODES = {
  VALID: 0,
  MALFORMED: -32091,
  KID_MISMATCH: -32092,
  CALL_BINDING_MISMATCH: -32094,
  AUDIENCE_MISMATCH: -32095,
  POLICY_OR_GRANT_INVALID: -32096,
  SIGNATURE_INVALID: -32098,
  EXPIRED: -32099,
};

const PREFIX = Buffer.from('PQ-AGENTIC-DELEGATION-V1\0', 'ascii');
const HOP_RE = /^shake256:[A-Za-z0-9_-]{43}$/;
const TOOL_RE = /^sha256:[0-9a-f]{64}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const MAX_INT = 9007199254740991n;

const ED_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const MLDSA65_ALGID = Buffer.from('300b0609608648016503040312', 'hex');

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64I = new Int16Array(128).fill(-1);
for (let i = 0; i < B64.length; i++) B64I[B64.charCodeAt(i)] = i;

class ParseError extends Error {}

class BadNumber {
  constructor(value) {
    this.value = value;
  }
}

class Parser {
  constructor(text) {
    this.s = text;
    this.i = 0;
    this.n = text.length;
  }

  parseDocument() {
    this.skip();
    const value = this.parseValue();
    this.skip();
    if (this.i !== this.n) throw new ParseError('trailing');
    return value;
  }

  peek() {
    return this.i < this.n ? this.s[this.i] : '';
  }

  skip() {
    while (this.i < this.n) {
      const c = this.s[this.i];
      if (c !== ' ' && c !== '\t' && c !== '\n' && c !== '\r') break;
      this.i++;
    }
  }

  expect(ch) {
    if (this.s[this.i] !== ch) throw new ParseError('expected');
    this.i++;
  }

  parseValue() {
    this.skip();
    const c = this.peek();
    if (c === '"') return this.parseString();
    if (c === '{') return this.parseObject();
    if (c === '[') return this.parseArray();
    if (c === 't') return this.literal('true', true);
    if (c === 'f') return this.literal('false', false);
    if (c === 'n') return this.literal('null', null);
    if (c === '-' || (c >= '0' && c <= '9')) return this.parseNumber();
    throw new ParseError('value');
  }

  literal(word, value) {
    if (this.s.slice(this.i, this.i + word.length) !== word) throw new ParseError('literal');
    this.i += word.length;
    return value;
  }

  parseObject() {
    this.expect('{');
    const obj = Object.create(null);
    this.skip();
    if (this.peek() === '}') {
      this.i++;
      return obj;
    }
    while (true) {
      if (this.peek() !== '"') throw new ParseError('key');
      const key = this.parseString();
      this.skip();
      this.expect(':');
      this.skip();
      const val = this.parseValue();
      if (Object.hasOwn(obj, key)) throw new ParseError('duplicate');
      obj[key] = val;
      this.skip();
      const c = this.peek();
      if (c === ',') {
        this.i++;
        this.skip();
        continue;
      }
      if (c === '}') {
        this.i++;
        return obj;
      }
      throw new ParseError('object');
    }
  }

  parseArray() {
    this.expect('[');
    const arr = [];
    this.skip();
    if (this.peek() === ']') {
      this.i++;
      return arr;
    }
    while (true) {
      arr.push(this.parseValue());
      this.skip();
      const c = this.peek();
      if (c === ',') {
        this.i++;
        this.skip();
        continue;
      }
      if (c === ']') {
        this.i++;
        return arr;
      }
      throw new ParseError('array');
    }
  }

  parseString() {
    this.expect('"');
    let out = '';
    while (this.i < this.n) {
      const c = this.s[this.i];
      if (c === '"') {
        this.i++;
        // RFC 8785 3.2.2.2: a lone surrogate cannot be serialized, so JCS must fail.
        if (!out.isWellFormed()) throw new ParseError('surrogate');
        return out;
      }
      if (c === '\\') {
        this.i++;
        if (this.i >= this.n) throw new ParseError('escape');
        const e = this.s[this.i++];
        if (e === '"' || e === '\\' || e === '/') out += e;
        else if (e === 'b') out += '\b';
        else if (e === 'f') out += '\f';
        else if (e === 'n') out += '\n';
        else if (e === 'r') out += '\r';
        else if (e === 't') out += '\t';
        else if (e === 'u') {
          const h = this.s.slice(this.i, this.i + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(h)) throw new ParseError('u');
          this.i += 4;
          out += String.fromCharCode(parseInt(h, 16));
        } else throw new ParseError('escape');
        continue;
      }
      if (c.charCodeAt(0) < 0x20) throw new ParseError('control');
      out += c;
      this.i++;
    }
    throw new ParseError('string');
  }

  parseNumber() {
    const start = this.i;
    if (this.s[this.i] === '-') this.i++;
    if (this.i >= this.n || this.s[this.i] < '0' || this.s[this.i] > '9') throw new ParseError('number');
    if (this.s[this.i] === '0') {
      this.i++;
      if (this.i < this.n && this.s[this.i] >= '0' && this.s[this.i] <= '9') throw new ParseError('leading zero');
    } else {
      while (this.i < this.n && this.s[this.i] >= '0' && this.s[this.i] <= '9') this.i++;
    }
    let fraction = false;
    let exponent = false;
    if (this.s[this.i] === '.') {
      fraction = true;
      this.i++;
      const frac = this.i;
      while (this.i < this.n && this.s[this.i] >= '0' && this.s[this.i] <= '9') this.i++;
      if (this.i === frac) throw new ParseError('fraction');
    }
    if (this.s[this.i] === 'e' || this.s[this.i] === 'E') {
      exponent = true;
      this.i++;
      if (this.s[this.i] === '+' || this.s[this.i] === '-') this.i++;
      const exp = this.i;
      while (this.i < this.n && this.s[this.i] >= '0' && this.s[this.i] <= '9') this.i++;
      if (this.i === exp) throw new ParseError('exponent');
    }
    const token = this.s.slice(start, this.i);
    if (!fraction && !exponent && /^(0|[1-9][0-9]*)$/.test(token)) {
      const bi = BigInt(token);
      if (bi <= MAX_INT) return Number(token);
    }
    const n = Number(token);
    // JCS (RFC 8785) cannot serialize a number outside the double range, so such a text fails here.
    if (!Number.isFinite(n)) throw new ParseError('number range');
    return new BadNumber(n);
  }
}

function parseJson(text) {
  if (typeof text !== 'string') return null;
  try {
    return new Parser(text).parseDocument();
  } catch (e) {
    if (e instanceof ParseError) return null;
    throw e;
  }
}

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof BadNumber);
}

function isProfileInt(v) {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
}

function asciiName(s) {
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) > 0x7f) return false;
  return true;
}

function profileOk(v) {
  if (v instanceof BadNumber) return false;
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return true;
  if (typeof v === 'number') return isProfileInt(v);
  if (Array.isArray(v)) {
    for (const x of v) if (!profileOk(x)) return false;
    return true;
  }
  if (isObj(v)) {
    for (const k of Object.keys(v)) {
      if (!asciiName(k) || !profileOk(v[k])) return false;
    }
    return true;
  }
  return false;
}

function stringArray(v) {
  return Array.isArray(v) && v.every((x) => typeof x === 'string');
}

function jcs(v) {
  if (v instanceof BadNumber) return JSON.stringify(v.value);
  if (v === null || typeof v === 'boolean' || typeof v === 'number') return JSON.stringify(v);
  if (typeof v === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(jcs).join(',')}]`;
  const keys = Object.keys(v).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${keys.map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(',')}}`;
}

function b64urlCanonical(s, expectLen) {
  if (typeof s !== 'string' || s.length === 0 || s.length % 4 === 1) return null;
  const out = Buffer.alloc(expectLen);
  let o = 0;
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const v = c < 128 ? B64I[c] : -1;
    if (v < 0) return null;
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (o >= expectLen) return null;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) return null;
  if (o !== expectLen) return null;
  return out;
}

function hexToBuf(h) {
  if (typeof h !== 'string' || h.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(h)) return null;
  return Buffer.from(h, 'hex');
}

function mldsa65Spki(pk) {
  const bit = Buffer.concat([Buffer.from('038207a100', 'hex'), pk]);
  return Buffer.concat([Buffer.from('308207b2', 'hex'), MLDSA65_ALGID, bit]);
}

function kidOf(ed, ml) {
  const digest = crypto.createHash('shake256', { outputLength: 32 }).update(ed).update(ml).digest();
  return `shake256:${digest.toString('base64url')}`;
}

function loadBundle(bundle) {
  const entries = [];
  if (!Array.isArray(bundle)) return entries;
  for (const e of bundle) {
    if (!isObj(e)) continue;
    const ed = hexToBuf(e.ed25519_public_key_hex);
    const ml = hexToBuf(e.ml_dsa_65_public_key_hex);
    if (!ed || ed.length !== 32 || !ml || ml.length !== 1952) continue;
    let edKey;
    let mlKey;
    try {
      edKey = crypto.createPublicKey({ key: Buffer.concat([ED_SPKI_PREFIX, ed]), format: 'der', type: 'spki' });
      mlKey = crypto.createPublicKey({ key: mldsa65Spki(ml), format: 'der', type: 'spki' });
    } catch {
      continue;
    }
    entries.push({
      edKey,
      mlKey,
      kid: kidOf(ed, ml),
      roots: Array.isArray(e.root_for_audiences) ? e.root_for_audiences : [],
    });
  }
  return entries;
}

function without(obj, drop) {
  const out = Object.create(null);
  for (const k of Object.keys(obj)) if (k !== drop) out[k] = obj[k];
  return out;
}

function preimage(unsigned) {
  return Buffer.concat([PREFIX, Buffer.from(jcs(unsigned), 'utf8')]);
}

function bothVerify(entry, unsigned, edSig, mlSig) {
  const msg = preimage(unsigned);
  try {
    return crypto.verify(null, msg, entry.edKey, edSig) === true
      && crypto.verify(null, msg, entry.mlKey, mlSig) === true;
  } catch {
    return false;
  }
}

function inWindow(iat, exp, t) {
  return typeof t === 'number' && Number.isFinite(t) && t >= iat - 60 && t <= exp + 60;
}

function classifyToken(token) {
  const i = token.lastIndexOf(':');
  if (i >= 0) {
    const last = token.slice(i + 1);
    if (/^(0|[1-9][0-9]*)$/.test(last)) return { kind: 'limit', name: token.slice(0, i), value: BigInt(last) };
  }
  return { kind: 'cap', token };
}

function indexScope(tokens) {
  const caps = new Set();
  const limits = new Map();
  for (const t of tokens) {
    const p = classifyToken(t);
    if (p.kind === 'cap') caps.add(p.token);
    else {
      if (!limits.has(p.name)) limits.set(p.name, []);
      limits.get(p.name).push(p.value);
    }
  }
  return { caps, limits };
}

// A covers B (A ⊇ B), including the proposed rule that a limit named in A is named in B.
function scopeCovers(aTokens, bTokens) {
  const A = indexScope(aTokens);
  const B = indexScope(bTokens);
  for (const c of B.caps) if (!A.caps.has(c)) return false;
  for (const [name, vals] of B.limits) {
    const ws = A.limits.get(name);
    if (!ws) return false;
    for (const v of vals) if (!ws.some((w) => v <= w)) return false;
  }
  for (const name of A.limits.keys()) if (!B.limits.has(name)) return false;
  return true;
}

function signatureBuffers(obj) {
  const sigs = obj.signatures;
  if (!isObj(sigs) || typeof sigs.ed25519 !== 'string' || typeof sigs.ml_dsa_65 !== 'string') return null;
  const ed = b64urlCanonical(sigs.ed25519, 64);
  const ml = b64urlCanonical(sigs.ml_dsa_65, 3309);
  if (!ed || !ml) return null;
  return { ed, ml };
}

// Steps 1.2-1.8. Returns the object, or a verdict string.
function envelopeObject(text, call) {
  const env = parseJson(text);
  if (!isObj(env)) return 'MALFORMED';
  if (Object.hasOwn(env, 'sig') || Object.hasOwn(env, 'signature')) return 'MALFORMED';
  const sigs = env.signatures;
  if (!isObj(sigs) || typeof sigs.ed25519 !== 'string' || typeof sigs.ml_dsa_65 !== 'string') return 'MALFORMED';
  if (typeof env.pq_profile !== 'string' || typeof env.suite_id !== 'string') return 'MALFORMED';
  if (!isProfileInt(env.policy_epoch) || typeof env.policy_manifest_sha256 !== 'string') return 'MALFORMED';
  if (typeof env.invoker_pq_kid !== 'string' || !stringArray(env.hop_chain_digests)) return 'MALFORMED';
  if (!stringArray(env.effective_scope) || typeof env.clean_context_root !== 'string') return 'MALFORMED';
  if (!isProfileInt(env.iat) || !isProfileInt(env.exp) || typeof env.nonce !== 'string') return 'MALFORMED';
  if (call != null) {
    if (typeof env.audience !== 'string' || typeof env.tool_name !== 'string' || typeof env.tool_args_sha256 !== 'string') {
      return 'MALFORMED';
    }
  }
  if (!profileOk(env)) return 'MALFORMED';
  if (!HOP_RE.test(env.invoker_pq_kid) || !env.hop_chain_digests.every((h) => HOP_RE.test(h))) return 'MALFORMED';
  if (Object.hasOwn(env, 'tool_args_sha256') && (typeof env.tool_args_sha256 !== 'string' || !TOOL_RE.test(env.tool_args_sha256))) {
    return 'MALFORMED';
  }
  if (!b64urlCanonical(sigs.ed25519, 64) || !b64urlCanonical(sigs.ml_dsa_65, 3309)) return 'MALFORMED';
  if (!(env.exp > env.iat)) return 'MALFORMED';
  return env;
}

function resolveReceipt(input) {
  const header = parseJson(input.header_text);
  if (!isObj(header) || typeof header.pq_profile !== 'string' || !isObj(header.receipt_ref)) return 'MALFORMED';
  const ref = header.receipt_ref;
  if (typeof ref.uri !== 'string' || typeof ref.sha256 !== 'string' || !SHA256_HEX_RE.test(ref.sha256)) return 'MALFORMED';
  if (!profileOk(header)) return 'MALFORMED';
  const store = input.witness_envelopes;
  if (!isObj(store) || typeof store[ref.uri] !== 'string') return 'MALFORMED';
  const text = store[ref.uri];
  const got = crypto.createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');
  if (got !== ref.sha256) return 'MALFORMED';
  const parsed = parseJson(text);
  if (parsed === null) return 'MALFORMED';
  if (jcs(parsed) !== text) return 'MALFORMED';
  return text;
}

function grantStructure(value) {
  if (!isObj(value)) return null;
  if (Object.hasOwn(value, 'sig') || Object.hasOwn(value, 'signature')) return null;
  if (typeof value.pq_profile !== 'string' || value.record_type !== 'session_grant') return null;
  if (typeof value.suite_id !== 'string' || typeof value.grant_id !== 'string') return null;
  if (!isProfileInt(value.hop_index)) return null;
  if (typeof value.issuer_pq_kid !== 'string' || !HOP_RE.test(value.issuer_pq_kid)) return null;
  if (typeof value.subject_pq_kid !== 'string' || !HOP_RE.test(value.subject_pq_kid)) return null;
  const parent = value.parent_grant_digest;
  if (!(parent === null || (typeof parent === 'string' && HOP_RE.test(parent)))) return null;
  if (typeof value.audience !== 'string' || !stringArray(value.granted_scope)) return null;
  if (!isProfileInt(value.policy_epoch) || typeof value.policy_manifest_sha256 !== 'string') return null;
  if (!isProfileInt(value.iat) || !isProfileInt(value.exp) || !(value.exp > value.iat)) return null;
  if (!isObj(value.signatures) || typeof value.signatures.ed25519 !== 'string' || typeof value.signatures.ml_dsa_65 !== 'string') {
    return null;
  }
  if (!profileOk(value)) return null;
  if (!signatureBuffers(value)) return null;
  return value;
}

function checkChain(input, env, entries) {
  const hops = env.hop_chain_digests;
  if (hops.length === 0) {
    const inv = entries.find((e) => e.kid === env.invoker_pq_kid);
    if (!inv || typeof env.audience !== 'string' || !inv.roots.includes(env.audience)) return 'POLICY_OR_GRANT_INVALID';
    return null;
  }
  const store = isObj(input.grants) ? input.grants : Object.create(null);
  const policy = input.active_policy;
  const parsed = [];
  for (let i = 0; i < hops.length; i++) {
    const H = hops[i];
    const text = store[H];
    if (typeof text !== 'string') return 'POLICY_OR_GRANT_INVALID';
    const raw = parseJson(text);
    if (raw === null) return 'POLICY_OR_GRANT_INVALID';
    const grant = grantStructure(raw);
    if (!grant) return 'POLICY_OR_GRANT_INVALID';
    const canon = jcs(grant);
    const digest = `shake256:${crypto.createHash('shake256', { outputLength: 32 }).update(Buffer.from(canon, 'utf8')).digest().toString('base64url')}`;
    if (digest !== H || text !== canon) return 'POLICY_OR_GRANT_INVALID';
    const issuer = entries.find((e) => e.kid === grant.issuer_pq_kid);
    const sigs = signatureBuffers(grant);
    if (!issuer || !bothVerify(issuer, without(grant, 'signatures'), sigs.ed, sigs.ml)) return 'POLICY_OR_GRANT_INVALID';
    if (!isObj(policy) || grant.policy_epoch !== policy.policy_epoch || grant.policy_manifest_sha256 !== policy.policy_manifest_sha256) {
      return 'POLICY_OR_GRANT_INVALID';
    }
    if (!inWindow(grant.iat, grant.exp, input.verification_time_unix)) return 'POLICY_OR_GRANT_INVALID';
    if (i === 0) {
      if (grant.parent_grant_digest !== null || !issuer.roots.includes(grant.audience)) return 'POLICY_OR_GRANT_INVALID';
    } else {
      const prev = parsed[i - 1];
      if (grant.parent_grant_digest !== hops[i - 1] || grant.issuer_pq_kid !== prev.subject_pq_kid) {
        return 'POLICY_OR_GRANT_INVALID';
      }
      if (!(prev.iat <= grant.iat && grant.iat < grant.exp && grant.exp <= prev.exp)) return 'POLICY_OR_GRANT_INVALID';
      if (!scopeCovers(prev.granted_scope, grant.granted_scope)) return 'POLICY_OR_GRANT_INVALID';
    }
    parsed.push(grant);
  }
  const last = parsed[parsed.length - 1];
  if (last.subject_pq_kid !== env.invoker_pq_kid) return 'POLICY_OR_GRANT_INVALID';
  if (!scopeCovers(last.granted_scope, env.effective_scope)) return 'POLICY_OR_GRANT_INVALID';
  return null;
}

function argumentValue(call) {
  if (call.arguments_present === false) return { ok: true, value: Object.create(null) };
  if (typeof call.arguments_text !== 'string') return { ok: false };
  const parsed = parseJson(call.arguments_text);
  // A successful parse of JSON null and a syntax error both come back as null.
  if (parsed === null) {
    if (!/^[\t\n\r ]*null[\t\n\r ]*$/.test(call.arguments_text)) return { ok: false };
    return { ok: true, value: null };
  }
  return { ok: true, value: parsed };
}

function checkCall(env, call) {
  if (call == null) return null;
  if (env.audience !== call.pep_audience) return 'AUDIENCE_MISMATCH';
  if (env.tool_name !== call.tool_name) return 'CALL_BINDING_MISMATCH';
  const args = argumentValue(call);
  if (!args.ok) return 'MALFORMED';
  const hex = crypto.createHash('sha256').update(Buffer.from(jcs(args.value), 'utf8')).digest('hex');
  if (env.tool_args_sha256 !== `sha256:${hex}`) return 'CALL_BINDING_MISMATCH';
  return null;
}

function verifyInput(input) {
  if (!isObj(input)) return 'MALFORMED';
  let envelopeText = input.envelope_text;
  if (typeof input.header_text === 'string') {
    const resolved = resolveReceipt(input);
    if (resolved === 'MALFORMED') return 'MALFORMED';
    envelopeText = resolved;
  }
  const call = input.call == null ? null : input.call;
  const env = envelopeObject(typeof envelopeText === 'string' ? envelopeText : '', call);
  if (typeof env === 'string') return env;
  const entries = loadBundle(input.trust_bundle);
  const invoker = entries.find((e) => e.kid === env.invoker_pq_kid);
  if (!invoker) return 'KID_MISMATCH';
  const sigs = signatureBuffers(env);
  if (!bothVerify(invoker, without(env, 'signatures'), sigs.ed, sigs.ml)) return 'SIGNATURE_INVALID';
  if (!inWindow(env.iat, env.exp, input.verification_time_unix)) return 'EXPIRED';
  if (input.mode === 'standalone') return 'VALID';
  if (input.mode !== 'pep') return 'MALFORMED';
  const policy = input.active_policy;
  if (!isObj(policy) || env.policy_epoch !== policy.policy_epoch || env.policy_manifest_sha256 !== policy.policy_manifest_sha256) {
    return 'POLICY_OR_GRANT_INVALID';
  }
  const chain = checkChain(input, env, entries);
  if (chain) return chain;
  const bound = checkCall(env, call);
  if (bound) return bound;
  return 'VALID';
}

const raw = readFileSync(0, 'utf8');
let verdict = 'MALFORMED';
try {
  const input = parseJson(raw);
  if (input === null) verdict = 'MALFORMED';
  else verdict = verifyInput(input);
} catch (e) {
  console.error(e && e.stack ? e.stack : String(e));
  process.exit(1);
}
process.stdout.write(`${JSON.stringify({ verdict, code: CODES[verdict] })}\n`);
