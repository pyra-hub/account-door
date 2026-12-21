#!/usr/bin/env node
/*
 * Drexton Forge — Account Door (domain-host build)
 * ------------------------------------------------
 * The account system for drextonforgewritingandinventionllc.com, rebuilt to
 * run on a small hosted service under the company's own subdomain
 * (account.drextonforgewritingandinventionllc.com). Squarespace cannot run
 * server-side code or a database (Squarespace Help Center: "Squarespace
 * doesn't support server-side code, including PHP, Ruby, Ruby on Rails, and
 * SQL"), so the door lives here and the domain points at it by DNS.
 *
 * Zero dependencies: Node's built-in http, fs and crypto only.
 * Data: one JSON file (DATA_FILE env, default ./data.json), written
 * atomically (tmp + rename) on every mutation.
 *
 * Run:  PORT=8080 SETUP_TOKEN=<one-time> node server.js
 *
 * Functions (mirroring the Muse artifact Account Door, plus tonight's
 * rulings): accounts & sign-in, click-to-sign rights agreement
 * (rights-v1-2026-12-17), work-in-progress acknowledgment, gift codes
 * (FORGE-XXXX-…, single-use, idempotent, revocable; pending recipients),
 * entitlements (BOOK, PLAYER LIFETIME, GAME MASTER), a sign-in ledger
 * (who, when, how long, where, how often) for the administrators, and
 * Scarlet's own administrator sign-in with her own key.
 */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const wa = require('./webauthn');

const PORT = process.env.PORT || 8080;
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const SETUP_TOKEN = process.env.SETUP_TOKEN || '';
const TERMS_VERSION = 'rights-v1-2026-12-17';
const FRONT_DOOR_URL = 'https://muse.ai/s/drexton-forge-front-door-2-xvf6xwqqxorsxnh/mUhtpqeJqJWgdlmravoJNfoqS7vj0vIjiWxyEhYayCQ';
const MUSIC_ROOM_URL = 'https://muse.ai/s/the-music-room-the-world-of-candomire-xmj70jekxaajs/iQ4CuNbWUmKh3TbvPue2CENCRh-8ZlbCTS4qRznNGMs';
const STUDIOS_URL = 'https://muse.ai/s/the-studios-of-candomire-zf6xexv18xpnxoxz/-eg6Bx8kMg-dTi-iTJMw6qxVSbKmQiSevXs9lJB6wcc';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 30; // 30 days

/* Passkeys (WebAuthn). The relying party is the door's own subdomain;
 * Joe's key is his phone fingerprint, and a passkey registered on the
 * Administrator account IS the Administrator's back door — the fingerprint
 * signs him in as Administrator. User verification (fingerprint/face) is
 * required in both ceremonies, never merely preferred. */
const WEBAUTHN_RP_ID = process.env.WEBAUTHN_RP_ID || 'account.drextonforgewritingandinventionllc.com';
const WEBAUTHN_ORIGIN = process.env.WEBAUTHN_ORIGIN || 'https://account.drextonforgewritingandinventionllc.com';
const WEBAUTHN_RP_NAME = process.env.WEBAUTHN_RP_NAME || 'Drexton Forge';
const WEBAUTHN_CHALLENGE_TTL_MS = Number(process.env.WEBAUTHN_CHALLENGE_TTL_MS || 300000);

/* ------------------------------------------------------------------ */
/* Data layer                                                          */
/* ------------------------------------------------------------------ */

function emptyData() {
  return {
    accounts: [],        // {id,name,email,passHash,role,authType,createdAt,rightsAcceptedAt,termsVersion}
    acknowledgments: [], // {id,accountId,signatureName,signedAt,termsVersion}
    giftCodes: [],       // {id,code,personName,grant,status,createdAt,createdBy,redeemedBy,redeemedAt,revokedAt,pendingId,kind} — kind 'forge' (admin-minted) or 'name' (Joe's coupon law: the code is the person's own full name)
    entitlements: [],    // {id,accountId,grant,sourceCodeId,grantedAt}
    sessions: [],        // {id,tokenHash,accountId,createdAt,lastSeenAt,ip,ua,where}
    passkeys: [],        // {id,accountId,credentialId,publicKeyJwk,signCount,label,createdAt,lastUsedAt}
    webauthnChallenges: [], // {id,challenge,purpose,accountId,createdAt,expiresAt} — single-use, fail closed
    ledger: [],          // {id,accountId,name,role,event,at,ip,ua,where,sessionId,durationSec}
    pendingRecipients: [], // {id,name,suggestedGrant,createdAt,fulfilledCodeId,couponName} — couponName, when set, is the full name that itself redeems as this gift (Joe's coupon law)
    settings: {
      bookReaderUrl: '',
      gameUrl: '',
    },
  };
}

let DB = emptyData();
function loadData() {
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    DB = Object.assign(emptyData(), parsed);
    DB.settings = Object.assign(emptyData().settings, parsed.settings || {});
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;
    DB = emptyData();
    saveData();
  }
}
function saveData() {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(DB, null, 2));
  fs.renameSync(tmp, DATA_FILE);
}
const uid = () => crypto.randomBytes(12).toString('hex');
const nowIso = () => new Date().toISOString();

/* ------------------------------------------------------------------ */
/* Passwords / tokens                                                  */
/* ------------------------------------------------------------------ */

function hashSecret(secret) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(secret), salt, 64).toString('hex');
  return `scrypt$${salt}$${hash}`;
}
function verifySecret(secret, stored) {
  try {
    const [, salt, hash] = String(stored).split('$');
    const calc = crypto.scryptSync(String(secret), salt, 64);
    const want = Buffer.from(hash, 'hex');
    return calc.length === want.length && crypto.timingSafeEqual(calc, want);
  } catch { return false; }
}
const tokenHash = (t) => crypto.createHash('sha256').update(String(t)).digest('hex');
function timingEq(a, b) {
  const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

/* ------------------------------------------------------------------ */
/* Gift codes                                                          */
/* ------------------------------------------------------------------ */

// Unambiguous alphabet: no 0/O, no 1/I.
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function newGiftCode() {
  for (;;) {
    const groups = [];
    for (let g = 0; g < 4; g++) {
      let s = '';
      const bytes = crypto.randomBytes(4);
      for (let i = 0; i < 4; i++) s += CODE_ALPHABET[bytes[i] % CODE_ALPHABET.length];
      groups.push(s);
    }
    const code = 'FORGE-' + groups.join('-');
    if (!DB.giftCodes.some((c) => c.code === code)) return code;
  }
}
const GRANTS = ['BOOK', 'PLAYER_LIFETIME', 'GAME_MASTER'];
// Joe's coupon law (2026-12-10, reaffirmed 2026-12-20): a gift code can
// carry the Book or a Player Lifetime — never Game Master (the Dungeon
// Master tier), and never the Administrator suite. Those doors open by
// purchase and by Joe's hand alone, never by a coupon.
const GIFTABLE_GRANTS = ['BOOK', 'PLAYER_LIFETIME'];
// A gift-code lookup is forgiving about the typing — case and stray
// spaces never decide whether a gift is real — because under Joe's
// coupon law the coupon for Geneva and Brett IS their own full name,
// typed the way a name is typed.
function normGiftCode(s) {
  return String(s == null ? '' : s).trim().replace(/\s+/g, ' ').toUpperCase();
}
const GRANT_LABEL = {
  BOOK: 'the Book — Volume One (text + audiobook)',
  PLAYER_LIFETIME: 'Player Lifetime — the game, the book, and the whole website at Player level, forever',
  GAME_MASTER: 'Game Master — build your own game',
};

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

function accountById(id) { return DB.accounts.find((a) => a.id === id) || null; }
function isAdmin(acct) { return acct && (acct.role === 'administrator' || acct.role === 'administrator-scarlet'); }
function entitlementsOf(accountId) { return DB.entitlements.filter((e) => e.accountId === accountId); }
function hasGrant(acct, grant) {
  if (!acct) return false;
  const mine = entitlementsOf(acct.id).map((e) => e.grant);
  if (mine.includes(grant)) return true;
  // Tonight's rulings: Player includes the book; Game Master stands above Player.
  if (grant === 'BOOK') return mine.includes('PLAYER_LIFETIME') || mine.includes('GAME_MASTER');
  if (grant === 'PLAYER_LIFETIME') return mine.includes('GAME_MASTER');
  return false;
}
function ackOf(accountId) { return DB.acknowledgments.find((a) => a.accountId === accountId) || null; }

function ledgerPush(acct, event, req, sessionId, durationSec, note) {
  DB.ledger.push({
    id: uid(),
    accountId: acct ? acct.id : null,
    name: acct ? acct.name : null,
    role: acct ? acct.role : null,
    event,
    at: nowIso(),
    ip: req.socket.remoteAddress || '',
    ua: (req.headers['user-agent'] || '').slice(0, 200),
    where: 'Account Door — account.drextonforgewritingandinventionllc.com',
    sessionId: sessionId || null,
    durationSec: (typeof durationSec === 'number') ? durationSec : null,
    note: note || null,
  });
}

function sessionFromReq(req) {
  const token = req.headers['x-session'] || '';
  if (!token) return null;
  const th = tokenHash(token);
  const s = DB.sessions.find((x) => x.tokenHash === th);
  if (!s) return null;
  if (Date.now() - new Date(s.createdAt).getTime() > SESSION_TTL_MS) {
    DB.sessions = DB.sessions.filter((x) => x.id !== s.id);
    saveData();
    return null;
  }
  s.lastSeenAt = nowIso();
  return s;
}
function requireSession(req) {
  const s = sessionFromReq(req);
  if (!s) return null;
  const acct = accountById(s.accountId);
  return acct ? { session: s, acct } : null;
}
function openSession(acct, req) {
  const token = crypto.randomBytes(32).toString('hex');
  const s = {
    id: uid(), tokenHash: tokenHash(token), accountId: acct.id,
    createdAt: nowIso(), lastSeenAt: nowIso(),
    ip: req.socket.remoteAddress || '',
    ua: (req.headers['user-agent'] || '').slice(0, 200),
    where: 'Account Door — account.drextonforgewritingandinventionllc.com',
  };
  DB.sessions.push(s);
  ledgerPush(acct, 'signin', req, s.id, null);
  saveData();
  return token;
}

/* Attempt throttling (in-memory). Sign-in is keyed per identifier+ip;
 * account creation reuses the same shape per connection (ADV-03). */
const attempts = new Map();
function throttled(key, limit) {
  const rec = attempts.get(key);
  if (!rec) return false;
  if (Date.now() - rec.first > 10 * 60 * 1000) { attempts.delete(key); return false; }
  return rec.count >= (limit || 8);
}
function noteAttempt(key) {
  const rec = attempts.get(key) || { count: 0, first: Date.now() };
  rec.count += 1;
  attempts.set(key, rec);
}

/* ------------------------------------------------------------------ */
/* Passkeys (WebAuthn)                                                 */
/* ------------------------------------------------------------------ */

const RP_ID_HASH = crypto.createHash('sha256').update(WEBAUTHN_RP_ID).digest();
function passkeysOf(accountId) { return DB.passkeys.filter((p) => p.accountId === accountId); }
function publicPasskey(p) {
  return { id: p.id, label: p.label, createdAt: p.createdAt, lastUsedAt: p.lastUsedAt };
}
const MAX_LIVE_CHALLENGES_PER_ACCOUNT = 5;
const MAX_LIVE_CHALLENGES_PER_IP = 20;
const MAX_LIVE_CHALLENGES_TOTAL = 200;
function newChallenge(purpose, accountId, req) {
  // Drop expired ceremonies while we are here; the store stays small.
  const nowMs = Date.now();
  DB.webauthnChallenges = DB.webauthnChallenges.filter((c) => new Date(c.expiresAt).getTime() > nowMs);
  // ADV-03: cap the ceremonies left standing open — per account, per
  // connection, and in total — so a flood of passkey starts cannot
  // swell the data file either. Returns null when a cap is reached.
  const ip = req ? (req.socket.remoteAddress || '') : '';
  if (DB.webauthnChallenges.length >= MAX_LIVE_CHALLENGES_TOTAL) return null;
  if (accountId && DB.webauthnChallenges.filter((c) => c.accountId === accountId).length >= MAX_LIVE_CHALLENGES_PER_ACCOUNT) return null;
  if (ip && DB.webauthnChallenges.filter((c) => c.ip === ip).length >= MAX_LIVE_CHALLENGES_PER_IP) return null;
  const rec = {
    id: uid(),
    challenge: wa.b64urlEncode(crypto.randomBytes(32)),
    purpose,
    accountId: accountId || null,
    ip,
    createdAt: nowIso(),
    expiresAt: new Date(nowMs + WEBAUTHN_CHALLENGE_TTL_MS).toISOString(),
  };
  DB.webauthnChallenges.push(rec);
  return rec;
}
/* Challenges are single-use: any finish attempt that names one consumes
 * it, success or failure — a ceremony can never be replayed. Returns the
 * record only when it stands, is unexpired, and matches the purpose. */
function takeChallenge(id, purpose) {
  const idx = DB.webauthnChallenges.findIndex((c) => c.id === id);
  if (idx < 0) return null;
  const rec = DB.webauthnChallenges[idx];
  DB.webauthnChallenges.splice(idx, 1);
  if (rec.purpose !== purpose) return null;
  if (Date.now() > new Date(rec.expiresAt).getTime()) return null;
  return rec;
}
function parseClientData(b64) {
  try { return JSON.parse(wa.b64urlDecode(String(b64 || '')).toString('utf8')); } catch { return null; }
}
function clientDataOk(cd, type, challenge) {
  return !!cd && cd.type === type && cd.challenge === challenge && cd.origin === WEBAUTHN_ORIGIN;
}
function authDataOk(ad) {
  return !!ad && ad.rpIdHash.length === RP_ID_HASH.length &&
    crypto.timingSafeEqual(ad.rpIdHash, RP_ID_HASH) && ad.flags.up;
}
function findAccount(identifier) {
  return DB.accounts.find((a) =>
    a.email === identifier ||
    a.name.toLowerCase() === identifier ||
    a.email.split('@')[0] === identifier) || null;
}

/* ------------------------------------------------------------------ */
/* Coupons (Joe's coupon law; rebuild #7, 2026-12-21). One resolution  */
/* road serves both doors a coupon can enter by: the coupon field on   */
/* the create-account page (at creation — the ONLY coupon field on     */
/* any page of this house) and the redeemgiftcode action itself.       */
/* resolveCoupon finds the gift — a standing FORGE record first, else  */
/* a name coupon materialized from its pending entry — and judges it   */
/* WITHOUT consuming it; applyCoupon does the consuming, so a refused  */
/* creation never burns a gift.                                        */
/* ------------------------------------------------------------------ */

function resolveCoupon(raw) {
  const input = normGiftCode(raw);
  if (!input) return { rec: null };
  let rec = DB.giftCodes.find((c) => normGiftCode(c.code) === input) || null;
  if (!rec) {
    // Joe's coupon law (2026-12-10, reaffirmed 2026-12-20): for Geneva
    // and Brett the coupon IS their own full name, bound to their
    // standing pending gift entries. The first use writes the gift's
    // record — so the Administrator's list shows it, the pending entry
    // stands fulfilled, and no second use of the name can ever stand.
    const p = DB.pendingRecipients.find((x) => !x.fulfilledCodeId && x.couponName && normGiftCode(x.couponName) === input);
    if (p && GIFTABLE_GRANTS.includes(p.suggestedGrant)) {
      rec = {
        id: uid(), code: p.couponName, personName: p.couponName, grant: p.suggestedGrant, status: 'unredeemed',
        createdAt: nowIso(), createdBy: 'Joe (coupon law — the name is the code)', redeemedBy: null, redeemedAt: null,
        revokedAt: null, pendingId: p.id, kind: 'name',
      };
      DB.giftCodes.push(rec);
      p.fulfilledCodeId = rec.id;
    }
  }
  if (!rec) return { error: 'That coupon code doesn\u2019t match any gift. Please check it and try again.' };
  if (!GIFTABLE_GRANTS.includes(rec.grant)) {
    return { error: 'That gift cannot be used — gift codes never carry Game Master or the Administrator suite.' };
  }
  if (rec.status === 'revoked') return { error: 'That gift was withdrawn. Please ask the Forge about it.' };
  if (rec.status === 'redeemed') return { error: 'That gift code has already been used.' };
  return { rec };
}

function applyCoupon(acct, rec) {
  rec.status = 'redeemed'; rec.redeemedBy = acct.id; rec.redeemedAt = nowIso();
  const ent = { id: uid(), accountId: acct.id, grant: rec.grant, sourceCodeId: rec.id, grantedAt: nowIso() };
  DB.entitlements.push(ent);
  return ent;
}

/* ------------------------------------------------------------------ */
/* API actions (names mirror the artifact's published actions)         */
/* ------------------------------------------------------------------ */

const api = {
  getgatestate() {
    return { ok: true, hasAccounts: DB.accounts.some((a) => a.role === 'administrator'), memberCount: DB.accounts.filter((a) => a.role !== 'administrator-scarlet').length };
  },

  createaccount(body, req) {
    // ADV-03: creation is throttled per connection, the same shape as
    // sign-in, so a scripted flood of sign-ups cannot swell the data file.
    const createKey = 'create|' + (req.socket.remoteAddress || '');
    if (throttled(createKey, 12)) return { ok: false, error: 'Too many accounts are being created from this connection. Please wait a few minutes and try again.' };
    noteAttempt(createKey);
    const name = String(body.name || '').trim();
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    // Rebuild #7 (Joe, 2026-12-21 ~10:41): account creation is NEVER the
    // Administrator claim — not before the claim, not with the setup
    // token, not ever. This road builds plain member accounts only; the
    // setup token is not even read here. The Administrator is born in
    // the fingerprint claim ceremony (claimstart/claimfinish) alone, so
    // no visitor or member can ever reach the Administrator setup by
    // creating an account.
    if (!name || !email) return { ok: false, error: 'Please fill in your name and email.' };
    if (!password) return { ok: false, error: 'Please fill in your name, email, and a password.' };
    if (password.length < 8) return { ok: false, error: 'Please choose a password of at least 8 characters.' };
    if (body.rightsAccepted !== true) {
      return { ok: false, error: 'Account creation needs the rights agreement accepted — please read it and tick the box.' };
    }
    if (DB.accounts.some((a) => a.email === email)) return { ok: false, error: 'An account with that email already stands. Try signing in.' };
    if (DB.accounts.some((a) => a.name.toLowerCase() === name.toLowerCase())) return { ok: false, error: 'That name is taken. Please choose another.' };
    // The coupon (Joe, 2026-12-21 ~10:45): the coupon field on the
    // create-account page is the one place a coupon is entered in this
    // house, and it is judged BEFORE the account stands — a bad coupon
    // refuses the creation in plain words and leaves no account and no
    // half-used gift behind it. Creation itself is the signing act (the
    // rights agreement is ticked on the same page), so the coupon lands
    // with the account: a name coupon typed here — Geneva's is her own
    // full name — puts Player Lifetime on the new account at once.
    let couponRec = null;
    if (String(body.couponCode || '').trim()) {
      const resolved = resolveCoupon(body.couponCode);
      if (resolved.error) return { ok: false, error: resolved.error };
      couponRec = resolved.rec;
    }
    const acct = {
      id: uid(), name, email,
      passHash: hashSecret(password),
      role: 'member', authType: 'password',
      createdAt: nowIso(), rightsAcceptedAt: nowIso(), termsVersion: TERMS_VERSION,
    };
    DB.accounts.push(acct);
    let ent = null;
    if (couponRec) ent = applyCoupon(acct, couponRec);
    saveData();
    const token = openSession(acct, req);
    const out = { ok: true, token, account: publicAccount(acct) };
    if (ent) {
      out.grant = ent.grant;
      out.entitlement = ent;
      out.message = `Your account stands, and your coupon is applied: ${GRANT_LABEL[ent.grant]}. Welcome to the Forge.`;
    }
    return out;
  },

  signin(body, req) {
    const identifier = String(body.identifier || '').trim().toLowerCase();
    const password = String(body.password || '');
    const key = identifier + '|' + (req.socket.remoteAddress || '');
    if (throttled(key)) return { ok: false, error: 'Too many tries. Please wait a few minutes and try again.' };
    const acct = DB.accounts.find((a) =>
      a.email === identifier ||
      a.name.toLowerCase() === identifier ||
      a.email.split('@')[0] === identifier);
    // Door law (Joe, 2026-12-20, final form ~14:46): the Administrator's
    // door opens by his fingerprint alone — username, then fingerprint.
    // His account is built with NO password: the claim lays down a hash of
    // a secret nobody holds, and the fingerprint registered in the claim
    // sitting burns even that. A password never opens his door, at any
    // stage, for anyone — so the check does not even reach the password.
    if (acct && acct.role === 'administrator') {
      noteAttempt(key);
      return { ok: false, error: 'The Administrator signs in with his fingerprint passkey. Passwords do not open that door.' };
    }
    if (!acct || !verifySecret(password, acct.passHash)) {
      noteAttempt(key);
      return { ok: false, error: 'That name and password do not match. Please try again.' };
    }
    attempts.delete(key);
    const token = openSession(acct, req);
    return { ok: true, token, account: publicAccount(acct) };
  },

  signout(body, req) {
    const ctx = requireSession(req);
    if (!ctx) return { ok: true };
    const { session, acct } = ctx;
    const durationSec = Math.max(0, Math.round((Date.now() - new Date(session.createdAt).getTime()) / 1000));
    DB.sessions = DB.sessions.filter((x) => x.id !== session.id);
    ledgerPush(acct, 'signout', req, session.id, durationSec);
    saveData();
    return { ok: true };
  },

  getsession(body, req) {
    const ctx = requireSession(req);
    if (!ctx) return { ok: false, error: 'Your session has expired. Please sign in again.' };
    const { acct } = ctx;
    const out = {
      ok: true,
      account: publicAccount(acct),
      acknowledgment: ackOf(acct.id),
      entitlements: entitlementsOf(acct.id),
      passkeys: passkeysOf(acct.id).map(publicPasskey),
      hasBook: isAdmin(acct) || hasGrant(acct, 'BOOK'),
      hasPlayer: isAdmin(acct) || hasGrant(acct, 'PLAYER_LIFETIME'),
      hasGameMaster: hasGrant(acct, 'GAME_MASTER'),
      bookReaderUrl: (isAdmin(acct) || hasGrant(acct, 'BOOK')) ? DB.settings.bookReaderUrl : '',
      gameUrl: (isAdmin(acct) || hasGrant(acct, 'PLAYER_LIFETIME')) ? DB.settings.gameUrl : '',
      frontDoorUrl: FRONT_DOOR_URL,
      musicRoomUrl: MUSIC_ROOM_URL,
      studiosUrl: STUDIOS_URL,
    };
    if (isAdmin(acct)) {
      out.members = DB.accounts.map((a) => ({
        ...publicAccount(a),
        entitlements: entitlementsOf(a.id),
        acknowledgment: !!ackOf(a.id),
        signinCount: DB.ledger.filter((l) => l.accountId === a.id && l.event === 'signin').length,
      }));
      out.giftCodes = DB.giftCodes.slice().reverse();
      out.pendingRecipients = DB.pendingRecipients.filter((p) => !p.fulfilledCodeId);
      out.settings = DB.settings;
    }
    return out;
  },

  signacknowledgment(body, req) {
    const ctx = requireSession(req);
    if (!ctx) return { ok: false, error: 'Your session has expired. Please sign in again.' };
    const signatureName = String(body.signatureName || '').trim();
    if (!signatureName) return { ok: false, error: 'Please type your name as your signature.' };
    if (ackOf(ctx.acct.id)) return { ok: true, acknowledgment: ackOf(ctx.acct.id), already: true };
    const ack = { id: uid(), accountId: ctx.acct.id, signatureName, signedAt: nowIso(), termsVersion: TERMS_VERSION };
    DB.acknowledgments.push(ack);
    saveData();
    return { ok: true, acknowledgment: ack };
  },

  creategiftcode(body, req) {
    const ctx = requireSession(req);
    if (!ctx || !isAdmin(ctx.acct)) return { ok: false, error: 'Only the Administrator can generate gift codes.' };
    let personName = String(body.personName || '').trim();
    let grant = String(body.grant || '');
    let pendingId = null;
    if (body.pendingId) {
      const p = DB.pendingRecipients.find((x) => x.id === body.pendingId && !x.fulfilledCodeId);
      if (!p) return { ok: false, error: 'That pending entry no longer stands.' };
      personName = p.name; grant = p.suggestedGrant; pendingId = p.id;
    }
    if (!personName) return { ok: false, error: 'Please name the person this gift is for.' };
    if (!GRANTS.includes(grant)) return { ok: false, error: 'Please choose what the gift grants.' };
    if (!GIFTABLE_GRANTS.includes(grant)) return { ok: false, error: 'Gift codes grant the Book or Player Lifetime only — never Game Master, never the Administrator suite.' };
    const rec = {
      id: uid(), code: newGiftCode(), personName, grant, status: 'unredeemed',
      createdAt: nowIso(), createdBy: ctx.acct.name, redeemedBy: null, redeemedAt: null, revokedAt: null, pendingId,
      kind: 'forge',
    };
    DB.giftCodes.push(rec);
    if (pendingId) {
      const p = DB.pendingRecipients.find((x) => x.id === pendingId);
      if (p) p.fulfilledCodeId = rec.id;
    }
    saveData();
    return { ok: true, giftCode: rec };
  },

  revokegiftcode(body, req) {
    const ctx = requireSession(req);
    if (!ctx || !isAdmin(ctx.acct)) return { ok: false, error: 'Only the Administrator can revoke gift codes.' };
    const rec = DB.giftCodes.find((c) => c.id === body.id || (body.code && normGiftCode(c.code) === normGiftCode(body.code)));
    if (!rec) return { ok: false, error: 'That gift code was not found.' };
    if (rec.status === 'redeemed') return { ok: false, error: 'That gift has already been redeemed, so it cannot be withdrawn.' };
    if (rec.status === 'revoked') return { ok: false, error: 'That gift was already withdrawn.' };
    rec.status = 'revoked'; rec.revokedAt = nowIso();
    saveData();
    return { ok: true, giftCode: rec };
  },

  redeemgiftcode(body, req) {
    // The redeem road stands for Scarlet's tooling and the later
    // products coupon page; since rebuild #7 no page of this house
    // carries a coupon box outside the create-account page (Joe,
    // 2026-12-21 ~10:45). Its law is unchanged: a live session, the
    // acknowledgment signed first, and a code is never consumed by an
    // account that already holds its grant.
    const ctx = requireSession(req);
    if (!ctx) return { ok: false, error: 'Your session has expired. Please sign in again.' };
    if (!ackOf(ctx.acct.id)) {
      return { ok: false, error: 'Please sign the work-in-progress acknowledgment first — the same step as buying — then enter your gift code.' };
    }
    const resolved = resolveCoupon(body.code);
    if (resolved.error) { saveData(); return { ok: false, error: resolved.error }; }
    const rec = resolved.rec;
    if (!rec) return { ok: false, error: 'That code doesn\u2019t match any gift. Please check it and try again.' };
    if (hasGrant(ctx.acct, rec.grant)) {
      saveData();
      return { ok: false, error: `You already have ${GRANT_LABEL[rec.grant]}. This code has NOT been used — please give it to someone else.`, notConsumed: true };
    }
    const ent = applyCoupon(ctx.acct, rec);
    saveData();
    return { ok: true, entitlement: ent, grant: rec.grant, message: `The gift is yours: ${GRANT_LABEL[rec.grant]}.` };
  },

  /* Rebuild #7 (Joe, 2026-12-21 ~10:44): the direct grant. Joe wants
   * Geneva to simply sign in and find the lifetime ALREADY on her
   * account — no coupon step for her at all — and until now no road
   * could write an entitlement except the holder redeeming a code
   * herself. This action is that road, and it is narrow: an
   * Administrator session only (Joe's own or Scarlet's key), a named
   * member account, the Book or Player Lifetime only — never Game
   * Master, never the Administrator suite — and every grant is
   * written into the sign-in ledger under the granting Administrator's
   * name, recorded as granted under Joe's order. */
  admingrant(body, req) {
    const ctx = requireSession(req);
    if (!ctx || !isAdmin(ctx.acct)) return { ok: false, error: 'Only the Administrator can grant standing directly.' };
    const target = accountById(String(body.accountId || ''));
    if (!target) return { ok: false, error: 'That account was not found.' };
    const grant = String(body.grant || '');
    if (!GRANTS.includes(grant)) return { ok: false, error: 'Please choose what the grant gives.' };
    if (!GIFTABLE_GRANTS.includes(grant)) {
      return { ok: false, error: 'A direct grant carries the Book or a Player Lifetime only — never Game Master, never the Administrator suite.' };
    }
    if (hasGrant(target, grant)) {
      return { ok: false, error: `${target.name} already has ${GRANT_LABEL[grant]}.`, already: true };
    }
    const ent = {
      id: uid(), accountId: target.id, grant, sourceCodeId: null,
      grantedAt: nowIso(), grantedBy: ctx.acct.id, via: 'admingrant',
    };
    DB.entitlements.push(ent);
    ledgerPush(target, 'grant', req, null, null,
      `${grant} granted directly by ${ctx.acct.name} (Administrator), under Joe\u2019s order (2026-12-21).`);
    saveData();
    return { ok: true, entitlement: ent, grant, account: publicAccount(target) };
  },

  /* The Book Gate (Joe, 2026-12-21 ~17:41): the “Listen to the Book”
   * button at the top of the member home page rides through this gate,
   * and the gate judges the member's standing HERE, on the server —
   * never in the page. The whole book is handed only to a member whose
   * standing carries it: a Book grant, a Player Lifetime (which
   * includes the book, by hasGrant), a Game Master standing, or the
   * Administrator. Everyone else signed in is handed the Prologue
   * alone — its five episodes, free forever — and any ask for the whole
   * book or for a later chapter is refused here, in plain words, with
   * the way to make the book theirs. The Reader link is served only
   * inside a verdict this gate returns, the same law getsession has
   * always kept: a member without the book is never served the link. */
  bookaccess(body, req) {
    const ctx = requireSession(req);
    if (!ctx) return { ok: false, error: 'Your session has expired. Please sign in again.' };
    const { acct } = ctx;
    const readerUrl = DB.settings.bookReaderUrl || '';
    if (!readerUrl) return { ok: false, error: 'The book shelf is being set right now. Please come back in a little while.' };
    const owner = isAdmin(acct) || hasGrant(acct, 'BOOK');
    const want = String(body.want || 'book');
    if (want === 'prologue') {
      const ep = parseInt(body.episode, 10);
      if (!(ep >= 1 && ep <= 5)) {
        return { ok: false, error: 'The Prologue has five episodes. Ask for one of those five and it is yours — the Prologue is free, forever.' };
      }
      return { ok: true, access: 'prologue', episode: ep, url: readerUrl };
    }
    if (want === 'chapter') {
      const ch = parseInt(body.chapter, 10);
      if (ch === 0) return { ok: true, access: 'prologue', episode: null, url: readerUrl };
      if (!owner) {
        return { ok: false, error: 'That chapter is part of the whole book, and the whole book opens when the book is yours. Book One is $10 — see the price sheet at the Front Door, pay there, and your standing will be applied to this account; then this button opens the whole book for you. The Prologue is free, forever.' };
      }
      return { ok: true, access: 'book', url: readerUrl };
    }
    // want === 'book' — the whole book.
    if (!owner) {
      return { ok: false, error: 'The whole book opens when the book is yours. Book One is $10 — see the price sheet at the Front Door, pay there, and your standing will be applied to this account; then this button opens the whole book for you. Until then, the Prologue is yours free — all five episodes, below.' };
    }
    return { ok: true, access: 'book', url: readerUrl };
  },

  resetpassword(body, req) {
    // Door law (Joe, 2026-12-20): the Administrator's door opens by his
    // fingerprint alone, and Scarlet's door by her own key alone. A
    // password reset would be a recovery path through a door that is not
    // the caller's to open — so the path is closed. There is no password
    // to reset: the Administrator has none once his fingerprint stands,
    // and Scarlet's key is hers alone and is never reset by anyone.
    return { ok: false, error: 'There is no password to reset. The Administrator\u2019s door opens by fingerprint only, and Scarlet\u2019s door by her own key alone.' };
  },

  /* New with the domain home: the sign-in ledger (Joe, 2026-12-17 21:20). */
  adminledger(body, req) {
    const ctx = requireSession(req);
    if (!ctx || !isAdmin(ctx.acct)) return { ok: false, error: 'Only the Administrator can read the sign-in ledger.' };
    const entries = DB.ledger.slice().reverse().slice(0, 500);
    const summary = DB.accounts.map((a) => {
      const mine = DB.ledger.filter((l) => l.accountId === a.id);
      const signins = mine.filter((l) => l.event === 'signin');
      const totalSec = mine.filter((l) => l.event === 'signout').reduce((s, l) => s + (l.durationSec || 0), 0);
      const last = signins[0];
      return {
        name: a.name, role: a.role,
        signinCount: signins.length, totalSec,
        lastSigninAt: last ? last.at : null, lastWhere: last ? last.where : null,
      };
    });
    return { ok: true, entries, summary };
  },

  adminsettings(body, req) {
    const ctx = requireSession(req);
    if (!ctx || !isAdmin(ctx.acct)) return { ok: false, error: 'Only the Administrator can change the door\u2019s settings.' };
    if (body.bookReaderUrl !== undefined) DB.settings.bookReaderUrl = String(body.bookReaderUrl).trim();
    if (body.gameUrl !== undefined) DB.settings.gameUrl = String(body.gameUrl).trim();
    saveData();
    return { ok: true, settings: DB.settings };
  },

  /* Passkeys. Registration rides a live session (the Administrator's claim
   * returns one, so his fingerprint is enrolled in the same sitting).
   * Authentication is usernameless: a discoverable credential, one touch,
   * and the holder is signed in as whoever the credential belongs to —
   * Joe's credential carries the Administrator account, so his fingerprint
   * signs him in AS ADMINISTRATOR. Scarlet's door is separate: her own
   * key, untouched by all of this. */
  /* The Administrator's claim ceremony (Joe, 2026-12-20 ~15:02, his exact
   * choreography): capture the fingerprint FIRST and use it as the lock.
   * claimstart opens a registration ceremony with no account and no
   * session — the fingerprint is captured before the account exists.
   * claimfinish verifies the setup token and the rights agreement, then
   * builds the Administrator account with that passkey already standing
   * as its only key (passHash 'passkey-only' from birth) and opens his
   * session: boom, he is in. */
  claimstart(body, req) {
    if (DB.accounts.some((a) => a.role === 'administrator')) {
      return { ok: false, error: 'The Administrator account already stands at this door.' };
    }
    const key = 'claim|' + (req.socket.remoteAddress || '');
    if (throttled(key, 12)) return { ok: false, error: 'Too many claim ceremonies from this connection. Please wait a few minutes.' };
    noteAttempt(key);
    const claimAccountId = uid();
    const rec = newChallenge('claim', claimAccountId, req);
    if (!rec) return { ok: false, error: 'Too many passkey ceremonies are standing open. Please finish one or wait a few minutes.' };
    saveData();
    return {
      ok: true,
      challengeId: rec.id,
      publicKey: {
        challenge: rec.challenge,
        rp: { id: WEBAUTHN_RP_ID, name: WEBAUTHN_RP_NAME },
        user: {
          id: wa.b64urlEncode(Buffer.from(claimAccountId, 'utf8')),
          name: 'administrator',
          displayName: 'Administrator',
        },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        timeout: WEBAUTHN_CHALLENGE_TTL_MS,
        attestation: 'none',
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
        excludeCredentials: [],
      },
    };
  },

  claimfinish(body, req) {
    if (DB.accounts.some((a) => a.role === 'administrator')) {
      return { ok: false, error: 'The Administrator account already stands at this door.' };
    }
    const name = String(body.name || '').trim();
    const email = String(body.email || '').trim().toLowerCase();
    if (!name || !email) return { ok: false, error: 'Please fill in your name and email.' };
    if (body.rightsAccepted !== true) {
      return { ok: false, error: 'Account creation needs the rights agreement accepted — please read it and tick the box.' };
    }
    if (!SETUP_TOKEN || !timingEq(body.setupToken || '', SETUP_TOKEN)) {
      return { ok: false, error: 'The Administrator account for this door has not been claimed yet. If you are the Administrator, enter the setup token from the door\u2019s runbook.' };
    }
    if (DB.accounts.some((a) => a.email === email)) return { ok: false, error: 'An account with that email already stands. Try signing in.' };
    if (DB.accounts.some((a) => a.name.toLowerCase() === name.toLowerCase())) return { ok: false, error: 'That name is taken. Please choose another.' };
    const fail = (error) => { saveData(); return { ok: false, error }; };
    const rec = takeChallenge(String(body.challengeId || ''), 'claim');
    if (!rec) return fail('That fingerprint ceremony has expired or was already used. Please capture your fingerprint again.');
    const resp = body.response || {};
    const cd = parseClientData(resp.clientDataJSON);
    if (!clientDataOk(cd, 'webauthn.create', rec.challenge)) {
      return fail('The passkey answer did not match this door. Please try again.');
    }
    let attObj = null;
    try {
      const decoded = wa.cborDecode(wa.b64urlDecode(String(resp.attestationObject || '')));
      attObj = decoded.value;
    } catch { attObj = null; }
    if (!attObj || !(attObj instanceof Map) || attObj.get('fmt') !== 'none') {
      return fail('That passkey could not be read. Please try again.');
    }
    const ad = wa.parseAuthenticatorData(attObj.get('authData'));
    if (!authDataOk(ad) || !ad.flags.uv || !ad.flags.at || !ad.attestedCredentialData) {
      return fail('That passkey could not be verified. Please try again.');
    }
    const credentialId = wa.b64urlEncode(ad.attestedCredentialData.credentialId);
    if (DB.passkeys.some((p) => p.credentialId === credentialId)) {
      return fail('That passkey already stands at this door.');
    }
    let jwk;
    try { jwk = wa.coseToJwk(ad.attestedCredentialData.credentialPublicKey); }
    catch { return fail('That passkey\u2019s key could not be read. Please try again.'); }
    const acct = {
      id: rec.accountId, name, email, passHash: 'passkey-only', role: 'administrator', authType: 'passkey',
      createdAt: nowIso(), rightsAcceptedAt: nowIso(), termsVersion: TERMS_VERSION,
    };
    DB.accounts.push(acct);
    const pk = {
      id: uid(), accountId: acct.id, credentialId, publicKeyJwk: jwk,
      signCount: ad.signCount,
      label: 'Phone fingerprint',
      createdAt: nowIso(), lastUsedAt: null,
    };
    DB.passkeys.push(pk);
    saveData();
    const token = openSession(acct, req);
    return { ok: true, token, account: publicAccount(acct) };
  },

  passkeyregisterstart(body, req) {
    const ctx = requireSession(req);
    if (!ctx) return { ok: false, error: 'Your session has expired. Please sign in again.' };
    const rec = newChallenge('register', ctx.acct.id, req);
    if (!rec) return { ok: false, error: 'Too many passkey ceremonies are standing open. Please finish one or wait a few minutes.' };
    saveData();
    return {
      ok: true,
      challengeId: rec.id,
      publicKey: {
        challenge: rec.challenge,
        rp: { id: WEBAUTHN_RP_ID, name: WEBAUTHN_RP_NAME },
        user: {
          id: wa.b64urlEncode(Buffer.from(ctx.acct.id, 'utf8')),
          name: ctx.acct.email,
          displayName: ctx.acct.name,
        },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        timeout: WEBAUTHN_CHALLENGE_TTL_MS,
        attestation: 'none',
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
        excludeCredentials: passkeysOf(ctx.acct.id).map((p) => ({ type: 'public-key', id: p.credentialId })),
      },
    };
  },

  passkeyregisterfinish(body, req) {
    const ctx = requireSession(req);
    if (!ctx) return { ok: false, error: 'Your session has expired. Please sign in again.' };
    const fail = (error) => { saveData(); return { ok: false, error }; };
    const rec = takeChallenge(String(body.challengeId || ''), 'register');
    if (!rec) return fail('That passkey ceremony has expired or was already used. Please try again.');
    if (rec.accountId !== ctx.acct.id) return fail('That passkey ceremony belongs to a different account.');
    const resp = body.response || {};
    const cd = parseClientData(resp.clientDataJSON);
    if (!clientDataOk(cd, 'webauthn.create', rec.challenge)) {
      return fail('The passkey answer did not match this door. Please try again.');
    }
    let attObj = null;
    try {
      const decoded = wa.cborDecode(wa.b64urlDecode(String(resp.attestationObject || '')));
      attObj = decoded.value;
    } catch { attObj = null; }
    if (!attObj || !(attObj instanceof Map) || attObj.get('fmt') !== 'none') {
      return fail('That passkey could not be read. Please try again.');
    }
    const ad = wa.parseAuthenticatorData(attObj.get('authData'));
    if (!authDataOk(ad) || !ad.flags.uv || !ad.flags.at || !ad.attestedCredentialData) {
      return fail('That passkey could not be verified. Please try again.');
    }
    const credentialId = wa.b64urlEncode(ad.attestedCredentialData.credentialId);
    if (DB.passkeys.some((p) => p.credentialId === credentialId)) {
      return fail('That passkey already stands at this door.');
    }
    let jwk;
    try { jwk = wa.coseToJwk(ad.attestedCredentialData.credentialPublicKey); }
    catch { return fail('That passkey\u2019s key could not be read. Please try again.'); }
    const pk = {
      id: uid(), accountId: ctx.acct.id, credentialId, publicKeyJwk: jwk,
      signCount: ad.signCount,
      label: String(body.label || 'Phone fingerprint').slice(0, 60) || 'Phone fingerprint',
      createdAt: nowIso(), lastUsedAt: null,
    };
    DB.passkeys.push(pk);
    // Door law: once the Administrator's fingerprint stands, his password
    // is burned — no password exists for that door ever again.
    if (ctx.acct.role === 'administrator') {
      ctx.acct.passHash = 'passkey-only';
      ctx.acct.authType = 'passkey';
    }
    saveData();
    return { ok: true, passkey: publicPasskey(pk) };
  },

  passkeyauthstart(body, req) {
    const identifier = String(body.identifier || '').trim().toLowerCase();
    let acct = null;
    if (identifier) {
      acct = findAccount(identifier);
      if (!acct || passkeysOf(acct.id).length === 0) {
        return { ok: false, error: 'No passkey stands for that account yet. Sign in the usual way, then add a passkey from your account home.' };
      }
    }
    const rec = newChallenge('auth', acct ? acct.id : null, req);
    if (!rec) return { ok: false, error: 'Too many passkey sign-ins are standing open. Please wait a few minutes and try again.' };
    saveData();
    return {
      ok: true,
      challengeId: rec.id,
      publicKey: {
        challenge: rec.challenge,
        rpId: WEBAUTHN_RP_ID,
        timeout: WEBAUTHN_CHALLENGE_TTL_MS,
        userVerification: 'required',
        allowCredentials: acct
          ? passkeysOf(acct.id).map((p) => ({ type: 'public-key', id: p.credentialId }))
          : [],
      },
    };
  },

  passkeyauthfinish(body, req) {
    const fail = (error) => { saveData(); return { ok: false, error }; };
    const rec = takeChallenge(String(body.challengeId || ''), 'auth');
    if (!rec) return fail('That sign-in has expired or was already used. Please try again.');
    const credentialId = String(body.id || body.rawId || '');
    const pk = DB.passkeys.find((p) => p.credentialId === credentialId);
    if (!pk) return fail('That passkey is not known at this door.');
    if (rec.accountId && rec.accountId !== pk.accountId) {
      return fail('That passkey does not belong to the account that asked. Please try again.');
    }
    const acct = accountById(pk.accountId);
    if (!acct) return fail('That passkey\u2019s account no longer stands.');
    const resp = body.response || {};
    const clientDataJSON = wa.b64urlDecode(String(resp.clientDataJSON || ''));
    const cd = parseClientData(resp.clientDataJSON);
    if (!clientDataOk(cd, 'webauthn.get', rec.challenge)) {
      return fail('The passkey answer did not match this door. Please try again.');
    }
    const authenticatorData = wa.b64urlDecode(String(resp.authenticatorData || ''));
    const ad = wa.parseAuthenticatorData(authenticatorData);
    if (!authDataOk(ad) || !ad.flags.uv) {
      return fail('That passkey could not be verified. Please try again.');
    }
    let verified = false;
    try {
      verified = wa.verifyAssertion({
        publicKeyJwk: pk.publicKeyJwk,
        authenticatorData,
        clientDataJSON,
        signature: wa.b64urlDecode(String(resp.signature || '')),
      });
    } catch { verified = false; }
    if (!verified) return fail('That fingerprint answer could not be verified. Please try again.');
    // Clone check: a copied authenticator replays an old counter.
    if (!(ad.signCount > pk.signCount || (ad.signCount === 0 && pk.signCount === 0))) {
      return fail('That passkey answer looks like a copy. Please use the original device.');
    }
    pk.signCount = ad.signCount;
    pk.lastUsedAt = nowIso();
    saveData();
    const token = openSession(acct, req);
    return { ok: true, token, account: publicAccount(acct) };
  },
};

function publicAccount(a) {
  return { id: a.id, name: a.name, email: a.email, role: a.role, createdAt: a.createdAt, termsVersion: a.termsVersion };
}

/* ------------------------------------------------------------------ */
/* HTTP layer                                                          */
/* ------------------------------------------------------------------ */

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 1e6) req.destroy(); });
    req.on('end', () => { try { resolve(data ? JSON.parse(data) : {}); } catch { resolve({}); } });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (req.method === 'POST' && url.pathname.startsWith('/api/')) {
    const name = url.pathname.slice(5).toLowerCase();
    const fn = api[name];
    if (!fn) { res.writeHead(404, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify({ ok: false, error: 'Unknown action.' })); }
    const body = await readBody(req);
    try {
      const out = fn(body, req);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(out));
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'The door stumbled. Please try again.' }));
    }
    return;
  }
  if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(PAGE_FRONT);
  }
  // Rebuild #7 (Joe, 2026-12-21 ~10:41–10:45): account creation lives on
  // its own page, reached by the Create an Account button on the front
  // page — and the Administrator's claim lives on its own unlinked page,
  // so no visitor or member ever meets the Administrator setup on a
  // public road.
  if (req.method === 'GET' && url.pathname === '/create') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(PAGE_CREATE);
  }
  if (req.method === 'GET' && url.pathname === '/claim') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(PAGE_CLAIM);
  }
  if (req.method === 'GET' && url.pathname === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, service: 'drexton-forge-account-door' }));
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
});

/* ------------------------------------------------------------------ */
/* The page — the house black-and-gold system (Front Door reference)   */
/* ------------------------------------------------------------------ */

const DOOR_CSS = `
  :root{
    --ink:#0a0906; --coal:#12100b; --panel:#171410; --panel2:#201b12;
    --edge:#3a3222; --edge2:#2a2517;
    --gold:#d9a441; --gold-bright:#f2c96b; --gold-pale:#ffe9b0; --gold-deep:#9a6f22;
    --text:#f3ead6; --soft:#cdbf9f; --dim:#9d8d68;
    --serif:Georgia,'Iowan Old Style','Times New Roman',serif;
    --ui:'Segoe UI',system-ui,-apple-system,'Helvetica Neue',sans-serif;
  }
  *{box-sizing:border-box}
  html{scroll-behavior:smooth}
  body{margin:0;color:var(--text);font-family:var(--serif);
    background:
      radial-gradient(900px 480px at 85% -80px, rgba(217,164,65,.14), transparent 60%),
      radial-gradient(700px 420px at 8% 0%, rgba(217,164,65,.08), transparent 55%),
      linear-gradient(180deg,#100e09 0%, #0a0906 45%, #060504 100%);
    min-height:100vh;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
  ::selection{background:rgba(217,164,65,.35)}
  a{color:var(--gold-bright)}
  a:hover{color:var(--gold-pale)}
  :focus-visible{outline:2px solid var(--gold-bright);outline-offset:2px}
  .topbar{position:sticky;top:0;z-index:5;display:flex;align-items:center;justify-content:space-between;gap:16px;
    padding:12px 20px;background:rgba(10,9,6,.72);border-bottom:1px solid var(--edge2);backdrop-filter:blur(6px);
    box-shadow:0 1px 0 rgba(217,164,65,.12)}
  .brand{font-family:var(--serif);line-height:1.15}
  .brand .b1{color:var(--gold-bright);font-size:19px;font-weight:600;letter-spacing:.14em}
  .brand .b2{color:var(--soft);font-size:12px;letter-spacing:.08em}
  .nav{display:flex;gap:18px;align-items:center;font-family:var(--ui);font-size:12px;letter-spacing:.12em;text-transform:uppercase}
  .nav a{color:var(--gold);text-decoration:none}
  .nav a:hover{color:var(--gold-pale);text-decoration:underline}
  .nav a.home-btn{border:1px solid var(--gold-deep);border-radius:8px;padding:7px 12px;color:var(--gold-bright);background:rgba(217,164,65,.10)}
  .nav a.home-btn:hover{color:var(--gold-pale);text-decoration:none;background:rgba(217,164,65,.18)}
  a.btnlink{display:inline-block;cursor:pointer;border:1px solid var(--gold-deep);border-radius:8px;padding:11px 18px;
    font-family:var(--ui);letter-spacing:.1em;text-transform:uppercase;font-size:13px;color:#171106;text-decoration:none;
    background:linear-gradient(180deg,var(--gold-bright),var(--gold))}
  a.btnlink:hover{filter:brightness(1.07);color:#171106}
  .wrap{max-width:880px;margin:0 auto;padding:28px 18px 60px}
  h1{font-weight:normal;color:var(--gold-pale);font-size:30px;letter-spacing:.01em;margin:.2em 0 .1em}
  h2{font-weight:normal;color:var(--gold-bright);font-size:21px;margin:1.2em 0 .5em;padding-bottom:8px;border-bottom:1px solid var(--edge2)}
  h3{font-weight:normal;color:var(--gold-pale);font-size:16px;margin:1em 0 .3em}
  p,li{color:var(--soft);line-height:1.55}
  .panel{background:linear-gradient(180deg,var(--panel),var(--coal));border:1px solid var(--edge2);border-radius:12px;
    padding:22px 24px;margin:18px 0;box-shadow:0 10px 30px rgba(0,0,0,.35)}
  .scrollx{overflow-x:auto;-webkit-overflow-scrolling:touch}
  .price{width:100%;border-collapse:collapse;margin:8px 0}
  .price td{padding:8px 6px;border-bottom:1px solid var(--edge2);color:var(--soft);vertical-align:top}
  .price tr:last-child td{border-bottom:none}
  .price td:last-child{text-align:right;color:var(--gold-pale);white-space:nowrap}
  label{display:block;font-family:var(--ui);font-size:12px;letter-spacing:.1em;text-transform:uppercase;color:var(--dim);margin:12px 0 5px}
  input[type=text],input[type=email],input[type=password],select{
    width:100%;padding:11px 12px;background:#0d0b07;border:1px solid var(--edge);border-radius:7px;color:var(--text);font-size:16px;font-family:var(--serif);
    transition:border-color .15s ease, box-shadow .15s ease}
  input[type=text]:hover,input[type=email]:hover,input[type=password]:hover,select:hover{border-color:#4d4230}
  input[type=text]:focus,input[type=email]:focus,input[type=password]:focus,select:focus{
    border-color:var(--gold);box-shadow:0 0 0 3px rgba(217,164,65,.18);outline:none}
  ::placeholder{color:#6f6247}
  input[type=checkbox]{accent-color:var(--gold)}
  button{cursor:pointer;border:1px solid var(--gold-deep);border-radius:8px;padding:11px 18px;font-family:var(--ui);
    letter-spacing:.1em;text-transform:uppercase;font-size:13px;color:#171106;
    background:linear-gradient(180deg,var(--gold-bright),var(--gold));
    transition:filter .15s ease, background .15s ease, transform .05s ease}
  button:hover:not(:disabled){filter:brightness(1.07)}
  button:active:not(:disabled){transform:translateY(1px)}
  button.plain{background:transparent;color:var(--gold-bright)}
  button.plain:hover:not(:disabled){background:rgba(217,164,65,.08);filter:none}
  button.hero{display:block;width:100%;padding:16px 18px;font-size:15px;letter-spacing:.12em;border-radius:10px;
    box-shadow:0 2px 14px rgba(217,164,65,.22)}
  button:disabled{opacity:.55;cursor:wait}
  .row{display:flex;gap:12px;flex-wrap:wrap;align-items:center}
  .divider{display:flex;align-items:center;gap:12px;margin:22px 0 4px;color:var(--dim);
    font-family:var(--ui);font-size:11px;letter-spacing:.14em;text-transform:uppercase}
  .divider::before,.divider::after{content:'';flex:1;height:1px;background:var(--edge2)}
  .msg{margin:12px 0;padding:11px 14px;border-radius:8px;border:1px solid var(--edge);border-left:3px solid var(--gold);background:#14110a;color:var(--gold-pale);display:none}
  .msg.ok{border-left-color:#7fae5c}
  .msg.err{border-color:#7a3b2e;border-left:3px solid #b0563f;color:#f0b8a6}
  .small{font-size:13px;color:var(--dim)}
  .empty{border:1px dashed var(--edge);border-radius:8px;padding:14px 16px;color:var(--dim);text-align:center;background:rgba(255,255,255,.01)}
  .agreement{max-height:190px;overflow:auto;border:1px solid var(--edge2);border-radius:8px;padding:12px 14px;background:#0d0b07}
  .agreement p{font-size:14px}
  .check{display:flex;gap:10px;align-items:flex-start;margin:12px 0}
  .check input{margin-top:4px;width:18px;height:18px}
  table.list{width:100%;border-collapse:collapse;font-size:14px}
  table.list th{font-family:var(--ui);font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--dim);text-align:left;padding:6px;border-bottom:1px solid var(--edge);white-space:nowrap}
  table.list td{padding:6px;border-bottom:1px solid var(--edge2);color:var(--soft);vertical-align:top}
  .code{font-family:ui-monospace,Menlo,Consolas,monospace;color:var(--gold-pale);font-size:17px;letter-spacing:.06em}
  #library p{border:1px solid var(--edge2);border-radius:8px;padding:12px 14px;background:#100d08;margin:10px 0}
  #library p a{font-size:17px;text-decoration:none}
  #library p a:hover{text-decoration:underline}
  #passkeyList p,#gifts p{margin:0;padding:9px 2px;border-bottom:1px solid var(--edge2)}
  #passkeyList p:last-child,#gifts p:last-child{border-bottom:none}
  #passkeyList p.empty,#gifts p.empty{border:1px dashed var(--edge)}
  #pending p{margin:8px 0}
  footer{border-top:1px solid var(--edge2);padding:22px 18px 30px;text-align:center;color:var(--dim);font-size:13px;line-height:1.9}
  footer a{text-decoration:none}
  footer a:hover{text-decoration:underline}
  .hidden{display:none !important}
  @media (max-width:640px){
    .nav a:not(.keep){display:none}
    h1{font-size:25px}
    .wrap{padding:20px 12px 44px}
    .panel{padding:18px 16px}
    .topbar{padding:10px 14px}
    button.hero{padding:15px 14px;font-size:14px}
  }
  @media (prefers-reduced-motion: reduce){
    html{scroll-behavior:auto}
    *{transition:none !important}
  }
`;

const PAGE_FRONT = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#0a0906">
<meta name="description" content="The Account Door of Drexton Forge Writing and Invention LLC — sign in to the World of Candomire.">
<title>Drexton Forge — Account Door</title>
<style>${DOOR_CSS}</style>
</head>
<body>
<div class="topbar">
  <div class="brand"><div class="b1">DREXTON FORGE</div><div class="b2">Writing and Invention LLC</div></div>
  <div class="nav">
    <a href="https://muse.ai/s/drexton-forge-front-door-2-xvf6xwqqxorsxnh/mUhtpqeJqJWgdlmravoJNfoqS7vj0vIjiWxyEhYayCQ">Front Door</a>
    <a href="https://muse.ai/s/the-music-room-the-world-of-candomire-xmj70jekxaajs/iQ4CuNbWUmKh3TbvPue2CENCRh-8ZlbCTS4qRznNGMs">The Music Room</a>
    <a href="https://muse.ai/s/the-studios-of-candomire-zf6xexv18xpnxoxz/-eg6Bx8kMg-dTi-iTJMw6qxVSbKmQiSevXs9lJB6wcc">The Studios</a>
    <a class="keep hidden home-btn" href="https://muse.ai/s/drexton-forge-front-door-2-xvf6xwqqxorsxnh/mUhtpqeJqJWgdlmravoJNfoqS7vj0vIjiWxyEhYayCQ" id="navHome">Home — Front Door</a>
    <a class="keep hidden" href="#" id="navSignOut">Sign Out</a>
  </div>
</div>

<div class="wrap">
  <h1>The Account Door</h1>
  <p>One door in, one door out. Your account is your key to the World of Candomire — the book, the game, and everything the Forge builds next.</p>

  <div id="msg" class="msg" role="status" aria-live="polite"></div>

  <!-- Signed-out gate -->
  <div id="gate">
    <div class="panel">
      <h2 style="margin-top:0">Sign In</h2>
      <p class="small" style="margin:0 0 10px">Two keys for two doors. The Administrator gets in with his fingerprint. Members get in with their username and password.</p>
      <button class="hero" id="btnPasskeySignIn">Sign In with a Passkey</button>
      <p class="small" style="text-align:center;margin:10px 0 0">One touch of your fingerprint or face — no name, no password to type. The Administrator signs in this way, and only this way. There is no password for his door, and there never will be.</p>
      <div id="memberSignIn" style="border-top:1px solid var(--edge2);margin-top:18px;padding-top:6px">
        <h3>Members — Sign In with Your Username and Password</h3>
        <label for="miUser">Username — your name, your email, or the part of your email before the @</label>
        <input type="text" id="miUser" autocomplete="username">
        <label for="miPw">Password</label>
        <input type="password" id="miPw" autocomplete="current-password">
        <div class="check"><input type="checkbox" id="miShow"><label for="miShow" style="margin:0;text-transform:none;letter-spacing:0;font-size:14px;color:var(--soft);font-family:var(--serif)">Show password</label></div>
        <div class="row" style="margin-top:12px"><button id="btnMemberSignIn" type="button">Sign In</button></div>
        <p class="small" style="margin:10px 0 0">Members: your username and password are your key. If you have laid down a passkey on your account, the passkey button above opens your door too.</p>
      </div>
    </div>

    <div class="panel">
      <h2 style="margin-top:0">New to the Forge?</h2>
      <p>Make your account on its own page — your name, your email, your password, and the Rights Agreement. If the Forge gave you a coupon, you will enter it there: the create-account page is the one place in this house where a coupon is entered.</p>
      <div class="row"><a class="btnlink hero" id="btnCreateAccount" href="/create">Create an Account</a></div>
    </div>

  </div>

  <!-- Signed-in home -->
  <div id="home" class="hidden">
    <div class="panel" id="bookPanel">
      <h2 style="margin-top:0">The Book — Volume One</h2>
      <button class="hero" id="btnListenBook">▶ Listen to the Book</button>
      <div id="bookGate" style="margin-top:12px"></div>
    </div>

    <div class="panel">
      <h2 style="margin-top:0" id="helloLine">Welcome</h2>
      <p id="standingLine" class="small"></p>
      <div class="row">
        <button class="plain" id="btnSignOut">Sign Out</button>
      </div>
    </div>

    <div class="panel">
      <h2 style="margin-top:0">Your Passkey</h2>
      <p>A passkey is your fingerprint or face on your own phone — it signs you in with one touch, no password to remember or type. Your passkey opens your door and no one else's.</p>
      <div id="passkeyList"></div>
      <div class="row" style="margin-top:12px"><button class="plain" id="btnAddPasskey">Add a Passkey (Phone Fingerprint)</button></div>
    </div>

    <div class="panel" id="ackPanel">
      <h2 style="margin-top:0">A Work in Progress — Your Acknowledgment</h2>
      <p>Candomire is a work in progress — an ongoing, updating story and world. Chapters, places, and people grow and change as the work continues. Signing below acknowledges that you understand the world you are entering is still being built. Signing is the same step as buying.</p>
      <div id="ackForm">
        <label for="ackName">Type your name as your signature</label>
        <input type="text" id="ackName">
        <div class="row" style="margin-top:12px"><button id="btnAck">Sign the Acknowledgment</button></div>
      </div>
      <p id="ackDone" class="hidden" style="color:var(--gold-pale)"></p>
    </div>

    <div class="panel">
      <h2 style="margin-top:0">The Library</h2>
      <div id="library"></div>
    </div>

    <div class="panel">
      <h2 style="margin-top:0">Your Gifts</h2>
      <div id="gifts"></div>
    </div>

    <!-- Administrator suite -->
    <div id="admin" class="hidden">
      <div class="panel" style="display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap">
        <div>
          <h2 style="margin:0;border-bottom:none;padding-bottom:0">Administrator</h2>
          <p class="small" style="margin:4px 0 0">The deep rooms of the house — reached deliberately, never a landing. The road home stands beside you.</p>
        </div>
        <a class="btnlink" id="adminHome" href="https://muse.ai/s/drexton-forge-front-door-2-xvf6xwqqxorsxnh/mUhtpqeJqJWgdlmravoJNfoqS7vj0vIjiWxyEhYayCQ">Home — Front Door</a>
      </div>

      <div class="panel">
        <h2 style="margin-top:0">Administrator — Gift Codes</h2>
        <label for="ngPerson">Gift for (person's name)</label>
        <input type="text" id="ngPerson">
        <label for="ngGrant">What it grants</label>
        <select id="ngGrant">
          <option value="BOOK">The Book — Volume One (text + audiobook)</option>
          <option value="PLAYER_LIFETIME">Player Lifetime</option>
        </select>
        <p class="small">Gift codes carry the Book or a Player Lifetime — never Game Master, never the Administrator suite.</p>
        <div class="row" style="margin-top:12px"><button id="btnGen">Generate Gift Code</button></div>
        <div id="newCode" style="margin-top:12px"></div>
        <h3>Pending Gifts</h3>
        <div id="pending"></div>
        <h3>All Gift Codes</h3>
        <div id="codeList"></div>
      </div>

      <div class="panel">
        <h2 style="margin-top:0">Administrator — Members</h2>
        <div id="members"></div>
      </div>

      <div class="panel">
        <h2 style="margin-top:0">Administrator — Sign-In Ledger</h2>
        <p class="small">Who signed in, when, for how long, where, and how often.</p>
        <div id="ledgerSummary"></div>
        <h3>Recent Sign-Ins</h3>
        <div id="ledger"></div>
      </div>

      <div class="panel">
        <h2 style="margin-top:0">Administrator — The Door's Settings</h2>
        <label for="setReader">Book Reader link (served only to members entitled to the book)</label>
        <input type="text" id="setReader">
        <label for="setGame">Game link (served only to Player and Game Master members)</label>
        <input type="text" id="setGame">
        <div class="row" style="margin-top:12px"><button id="btnSettings">Save Settings</button></div>
      </div>
    </div>
  </div>
</div>

<footer>
  &copy; 2026 Drexton Forge Writing and Invention LLC<br>
  Written by Joseph (Pyra) Lanier and Scarlett Lanier<br>
  Questions? Write to us at <a href="mailto:pyra@drextonforgewritingandinventionllc.com">pyra@drextonforgewritingandinventionllc.com</a><br>
  The Prologue is free, forever.
</footer>

<script>
var token = localStorage.getItem('df_token') || '';
var me = null;

function msg(text, isErr){
  var m = document.getElementById('msg');
  m.textContent = text || '';
  m.className = 'msg' + (isErr ? ' err' : (text ? ' ok' : ''));
  m.style.display = text ? 'block' : 'none';
  if (text) window.scrollTo({top:0, behavior:'smooth'});
}
function call(action, body){
  return fetch('/api/' + action, {
    method:'POST',
    headers:{'Content-Type':'application/json','X-Session':token},
    body: JSON.stringify(body || {})
  }).then(function(r){ return r.json(); });
}
function withBusy(btn, p){
  if (btn) btn.disabled = true;
  return Promise.resolve(p).then(function(v){ if (btn) btn.disabled = false; return v; },
    function(e){ if (btn) btn.disabled = false; throw e; });
}
function fmtDate(s){ if(!s) return '—'; var d=new Date(s); return d.toLocaleString(); }
function fmtDur(sec){ if(sec==null) return '—'; var m=Math.floor(sec/60), h=Math.floor(m/60); return h>0 ? (h+'h '+(m%60)+'m') : (m+'m '+(sec%60)+'s'); }
function b64urlToBuf(s){ s=String(s).replace(/-/g,'+').replace(/_/g,'/'); while(s.length%4) s+='='; var bin=atob(s); var b=new Uint8Array(bin.length); for(var i=0;i<bin.length;i++) b[i]=bin.charCodeAt(i); return b.buffer; }
function bufToB64url(buf){ var b=new Uint8Array(buf); var s=''; for(var i=0;i<b.length;i++) s+=String.fromCharCode(b[i]); return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,''); }
/* ADV-01: every string a person typed — account names, gift person
 * names, passkey labels, signatures — is DATA, never markup. It is
 * escaped before it is allowed anywhere near innerHTML, so a poisoned
 * name can never run as script in an administrator's browser. */
function esc(s){
  return String(s == null ? '' : s).replace(/[&<>"']/g, function(ch){
    return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch];
  });
}

function showGate(){
  // Rebuild #7 (Joe, 2026-12-21): the gate is the front face and nothing
  // else — sign-in, and the road to the create-account page. It never
  // morphs into the Administrator setup, in any state of the door: the
  // claim lives on its own unlinked page (/claim) and closes forever
  // once the Administrator stands.
  document.getElementById('gate').classList.remove('hidden');
  document.getElementById('home').classList.add('hidden');
  document.getElementById('navHome').classList.add('hidden');
  document.getElementById('navSignOut').classList.add('hidden');
}
function showHome(){
  document.getElementById('gate').classList.add('hidden');
  document.getElementById('home').classList.remove('hidden');
  document.getElementById('navHome').classList.remove('hidden');
  document.getElementById('navSignOut').classList.remove('hidden');
  refresh();
}
function refresh(){
  return call('getsession').then(function(s){
    if (!s.ok){ token=''; localStorage.removeItem('df_token'); showGate(); return; }
    me = s;
    // The road home (Joe, 2026-12-21 ~09:06): both Home — Front Door
    // controls — the sticky top bar's and the Administrator suite's
    // header — carry the session's own Front Door address, so no
    // signed-in page of this house is ever a dead end.
    var homeUrl = s.frontDoorUrl || '#';
    document.getElementById('navHome').setAttribute('href', homeUrl);
    document.getElementById('adminHome').setAttribute('href', homeUrl);
    document.getElementById('helloLine').textContent = 'Welcome, ' + s.account.name;
    var roles = {administrator:'Administrator', 'administrator-scarlet':'Administrator — Scarlet', member:'Member'};
    document.getElementById('standingLine').textContent =
      (roles[s.account.role] || 'Member') + ' · account since ' + fmtDate(s.account.createdAt) +
      ' · rights agreement ' + s.account.termsVersion;
    // acknowledgment
    if (s.acknowledgment){
      document.getElementById('ackForm').classList.add('hidden');
      var ad = document.getElementById('ackDone');
      ad.classList.remove('hidden');
      ad.textContent = 'Signed by ' + s.acknowledgment.signatureName + ' on ' + fmtDate(s.acknowledgment.signedAt) + '.';
    } else {
      document.getElementById('ackForm').classList.remove('hidden');
      document.getElementById('ackDone').classList.add('hidden');
    }
    // passkeys
    var pkEl = document.getElementById('passkeyList');
    if (s.passkeys && s.passkeys.length){
      pkEl.innerHTML = s.passkeys.map(function(p){
        return '<p>' + esc(p.label) + ' — added ' + fmtDate(p.createdAt) +
          (p.lastUsedAt ? ' · last used ' + fmtDate(p.lastUsedAt) : ' · not used yet') + '</p>';
      }).join('');
    } else {
      pkEl.innerHTML = '<p class="empty">No passkey yet. Add one and this door opens with your fingerprint.</p>';
    }
    // library
    var lib = [];
    lib.push('<p><a href="' + esc(s.frontDoorUrl || '#') + '">The Front Door — the whole website</a><br><span class="small">Every room of Drexton Forge starts here.</span></p>');
    lib.push('<p><a href="' + esc(s.musicRoomUrl || '#') + '">The Music Room — the songs</a><br><span class="small">The music of Candomire, plain audio.</span></p>');
    lib.push('<p><a href="' + esc(s.studiosUrl || '#') + '">The Studios of Candomire</a><br><span class="small">Where the Forge makes its work — the rooms and the production board.</span></p>');
    lib.push('<p><a href="#bookPanel">Listen to the Book</a><br><span class="small">The gold button at the top of this page is the road to the book: the whole book for members whose standing carries it — the Prologue, free forever, for everyone else.</span></p>');
    if (!s.hasBook){
      lib.push('<p>The whole book opens with a Book gift code, a Player Lifetime pass, or a purchase — see the price sheet. A coupon from the Forge is entered when an account is created; if you already hold an account, ask the Forge and your standing will be applied for you.</p>');
    }
    if (s.hasPlayer){
      lib.push('<p><a href="' + esc(s.gameUrl) + '">Play — the Tabletop</a><br><span class="small">Your Player standing opens the game.</span></p>');
    }
    document.getElementById('library').innerHTML = lib.join('');
    // gifts
    var g = document.getElementById('gifts');
    if (s.entitlements && s.entitlements.length){
      g.innerHTML = s.entitlements.map(function(e){
        return '<p>' + esc(e.grant.replace(/_/g,' ')) + ' — granted ' + fmtDate(e.grantedAt) + '</p>';
      }).join('');
    } else {
      g.innerHTML = '<p class="empty">No gifts yet. A gift code from the Forge appears here when you redeem it.</p>';
    }
    // admin
    var isAdmin = (s.account.role === 'administrator' || s.account.role === 'administrator-scarlet');
    document.getElementById('admin').classList.toggle('hidden', !isAdmin);
    if (isAdmin){
      document.getElementById('pending').innerHTML = (s.pendingRecipients && s.pendingRecipients.length)
        ? s.pendingRecipients.map(function(p){
            return '<p>' + esc(p.name) + ' — ' + esc(p.suggestedGrant.replace(/_/g,' ')) +
              ' <button class="plain" data-pending="' + esc(p.id) + '">Generate</button></p>';
          }).join('')
        : '<p class="empty">No pending gifts.</p>';
      document.querySelectorAll('[data-pending]').forEach(function(b){
        b.addEventListener('click', function(){ genCode({pendingId: b.getAttribute('data-pending')}); });
      });
      document.getElementById('codeList').innerHTML = (s.giftCodes && s.giftCodes.length)
        ? '<div class="scrollx"><table class="list"><tr><th>Code</th><th>For</th><th>Grants</th><th>Status</th><th></th></tr>' +
          s.giftCodes.map(function(c){
            var st = c.status + (c.status==='redeemed' ? ' · ' + fmtDate(c.redeemedAt) : '');
            var btn = c.status==='unredeemed' ? '<button class="plain" data-revoke="' + esc(c.id) + '">Revoke</button>' : '';
            return '<tr><td class="code" style="font-size:13px">' + esc(c.code) + '</td><td>' + esc(c.personName) + '</td><td>' + esc(c.grant.replace(/_/g,' ')) + '</td><td>' + esc(st) + '</td><td>' + btn + '</td></tr>';
          }).join('') + '</table></div>'
        : '<p class="empty">No gift codes yet.</p>';
      document.querySelectorAll('[data-revoke]').forEach(function(b){
        b.addEventListener('click', function(){
          call('revokegiftcode', {id: b.getAttribute('data-revoke')}).then(function(r){
            msg(r.ok ? 'The gift was withdrawn.' : r.error, !r.ok); refresh();
          });
        });
      });
      document.getElementById('members').innerHTML = (s.members && s.members.length)
        ? '<div class="scrollx"><table class="list"><tr><th>Name</th><th>Role</th><th>Acknowledged</th><th>Entitlements</th><th>Sign-ins</th></tr>' +
          s.members.map(function(m){
            return '<tr><td>' + esc(m.name) + '</td><td>' + esc(m.role) + '</td><td>' + (m.acknowledgment ? 'yes' : 'no') + '</td><td>' +
              esc(m.entitlements.map(function(e){return e.grant.replace(/_/g,' ')}).join(', ') || '—') + '</td><td>' + m.signinCount + '</td></tr>';
          }).join('') + '</table></div>'
        : '<p class="empty">No members yet.</p>';
      call('adminledger').then(function(L){
        if (!L.ok) return;
        document.getElementById('ledgerSummary').innerHTML =
          '<div class="scrollx"><table class="list"><tr><th>Who</th><th>Sign-ins</th><th>Total time</th><th>Last sign-in</th><th>Where</th></tr>' +
          L.summary.map(function(x){
            return '<tr><td>' + esc(x.name) + '</td><td>' + x.signinCount + '</td><td>' + fmtDur(x.totalSec) + '</td><td>' + fmtDate(x.lastSigninAt) + '</td><td>' + esc(x.lastWhere || '—') + '</td></tr>';
          }).join('') + '</table></div>';
        document.getElementById('ledger').innerHTML =
          '<div class="scrollx"><table class="list"><tr><th>When</th><th>Who</th><th>Event</th><th>Duration</th><th>Where</th></tr>' +
          L.entries.map(function(e){
            return '<tr><td>' + fmtDate(e.at) + '</td><td>' + esc(e.name || '—') + '</td><td>' + esc(e.event) + '</td><td>' + fmtDur(e.durationSec) + '</td><td>' + esc(e.where || '') + '</td></tr>';
          }).join('') + '</table></div>';
      });
      if (s.settings){
        document.getElementById('setReader').value = s.settings.bookReaderUrl || '';
        document.getElementById('setGame').value = s.settings.gameUrl || '';
      }
    }
  });
}
function genCode(body){
  body = body || {};
  if (!body.pendingId){
    body.personName = document.getElementById('ngPerson').value;
    body.grant = document.getElementById('ngGrant').value;
  }
  return call('creategiftcode', body).then(function(r){
    if (!r.ok){ msg(r.error, true); return; }
    document.getElementById('newCode').innerHTML =
      '<p>For ' + esc(r.giftCode.personName) + ':</p><p class="code">' + esc(r.giftCode.code) + '</p>';
    msg('Gift code generated for ' + r.giftCode.personName + '.');
    refresh();
  });
}

// Joe's door: one touch. This handler reads no name and no password — the
// passkey itself says whose door it opens.
document.getElementById('btnPasskeySignIn').addEventListener('click', function(){
  if (!window.PublicKeyCredential){ msg('This device does not offer passkeys.', true); return; }
  var btn = this;
  btn.disabled = true;
  var done = function(){ btn.disabled = false; };
  call('passkeyauthstart', {}).then(function(st){
    if (!st.ok){ done(); msg(st.error, true); return; }
    var opts = st.publicKey;
    opts.challenge = b64urlToBuf(opts.challenge);
    opts.allowCredentials = (opts.allowCredentials || []).map(function(c){ return {type:'public-key', id: b64urlToBuf(c.id)}; });
    navigator.credentials.get({publicKey: opts}).then(function(cred){
      call('passkeyauthfinish', {
        challengeId: st.challengeId,
        id: bufToB64url(cred.rawId),
        rawId: bufToB64url(cred.rawId),
        type: cred.type,
        response: {
          clientDataJSON: bufToB64url(cred.response.clientDataJSON),
          authenticatorData: bufToB64url(cred.response.authenticatorData),
          signature: bufToB64url(cred.response.signature),
          userHandle: cred.response.userHandle ? bufToB64url(cred.response.userHandle) : null
        }
      }).then(function(r){
        done();
        if (!r.ok){ msg(r.error, true); return; }
        token = r.token; localStorage.setItem('df_token', token);
        msg('Signed in. Welcome to the Forge.');
        goHome();
      });
    }).catch(function(){ done(); msg('The passkey sign-in was cancelled.', true); });
  }).catch(function(){ done(); msg('The door stumbled. Please try again.', true); });
});
document.getElementById('miShow').addEventListener('change', function(){
  document.getElementById('miPw').type = this.checked ? 'text' : 'password';
});
// Joe's door law (2026-12-20 ~22:22): every sign-in — a member's
// password, a passkey touch, the Administrator's own fingerprint —
// lands on the HOME PAGE (the Front Door), the one page that carries
// the links to all the rooms. The door page itself stays standing for
// the work that lives here alone: the Administrator's code page and
// the account tools, reached deliberately, never as a landing.
function goHome(){
  call('getsession', {}).then(function(r){
    if (r && r.ok && r.frontDoorUrl){ location.href = r.frontDoorUrl; return; }
    showHome();
  }).catch(function(){ showHome(); });
}
// The members' road (Joe, 2026-12-20 ~18:11 — rebuild #3): sign in,
// sign out is the number-one priority. A member gets in with a username
// — her name, her email, or the part of her email before the @ — and
// her password, on the server's own password road. That road refuses
// the Administrator by law; his door above opens by fingerprint alone.
// Sign-out stands in the signed-in home, as it always has.
document.getElementById('btnMemberSignIn').addEventListener('click', function(){
  var identifier = document.getElementById('miUser').value;
  var password = document.getElementById('miPw').value;
  if (!identifier.trim() || !password){ msg('Please fill in your username and your password.', true); return; }
  withBusy(this, call('signin', { identifier: identifier, password: password }).then(function(r){
    if (!r.ok){ msg(r.error, true); return; }
    token = r.token; localStorage.setItem('df_token', token);
    document.getElementById('miPw').value = '';
    msg('Signed in. Welcome to the Forge.');
    goHome();
  }));
});
document.getElementById('btnAddPasskey').addEventListener('click', function(){
  if (!window.PublicKeyCredential){ msg('This device does not offer passkeys.', true); return; }
  var btn = this;
  btn.disabled = true;
  var done = function(){ btn.disabled = false; };
  call('passkeyregisterstart', {}).then(function(st){
    if (!st.ok){ done(); msg(st.error, true); return; }
    var opts = st.publicKey;
    opts.challenge = b64urlToBuf(opts.challenge);
    opts.user.id = b64urlToBuf(opts.user.id);
    opts.excludeCredentials = (opts.excludeCredentials || []).map(function(c){ return {type:'public-key', id: b64urlToBuf(c.id)}; });
    navigator.credentials.create({publicKey: opts}).then(function(cred){
      call('passkeyregisterfinish', {
        challengeId: st.challengeId,
        id: bufToB64url(cred.rawId),
        rawId: bufToB64url(cred.rawId),
        type: cred.type,
        label: 'Phone fingerprint',
        response: {
          clientDataJSON: bufToB64url(cred.response.clientDataJSON),
          attestationObject: bufToB64url(cred.response.attestationObject)
        }
      }).then(function(r){
        done();
        msg(r.ok ? 'Your passkey stands. This door now opens with your fingerprint.' : r.error, !r.ok);
        refresh();
      });
    }).catch(function(){ done(); msg('Adding the passkey was cancelled.', true); });
  }).catch(function(){ done(); msg('The door stumbled. Please try again.', true); });
});
function doSignOut(){
  call('signout').then(function(){
    token=''; localStorage.removeItem('df_token'); msg('Signed out. The door keeps your place.');
    showGate();
  });
}
document.getElementById('btnSignOut').addEventListener('click', doSignOut);
document.getElementById('navSignOut').addEventListener('click', function(e){ e.preventDefault(); doSignOut(); });
/* The Book Gate (Joe, 2026-12-21 ~17:41): the Listen to the Book button
 * asks the DOOR, never decides here. The server judges the member's
 * standing and answers with a verdict: the whole book for a member
 * whose standing carries it; for everyone else, the refusal's plain
 * words and the Prologue's five episodes — each episode button asks
 * the gate again for that episode alone. No Reader link is ever
 * rendered into this page for a member the gate has not passed. */
document.getElementById('btnListenBook').addEventListener('click', function(){
  var box = document.getElementById('bookGate');
  box.innerHTML = '<p class="small">Asking the door…</p>';
  call('bookaccess', {want:'book'}).then(function(r){
    if (r.ok && r.access === 'book' && r.url){
      box.innerHTML = '<p style="color:var(--gold-pale)">The whole book is open to you.</p>' +
        '<div class="row"><a class="btnlink" href="' + esc(r.url) + '" target="_blank" rel="noopener">Open the Book — Volume One</a></div>';
      window.open(r.url, '_blank');
    } else {
      var h = '<p>' + esc(r.error || 'The whole book opens when the book is yours.') + '</p>' +
        '<h3>The Prologue — Free</h3>' +
        '<p class="small">All five episodes of the Prologue are yours now. Choose one:</p><div class="row">';
      for (var i = 1; i <= 5; i++){
        h += '<button class="plain" data-prologue="' + i + '">Episode ' + i + '</button>';
      }
      h += '</div>';
      box.innerHTML = h;
      box.querySelectorAll('[data-prologue]').forEach(function(b){
        b.addEventListener('click', function(){
          call('bookaccess', {want:'prologue', episode: parseInt(b.getAttribute('data-prologue'), 10)}).then(function(pr){
            if (pr.ok && pr.url){ window.open(pr.url, '_blank'); }
            else { msg(pr.error || 'The door stumbled. Please try again.', true); }
          });
        });
      });
    }
  });
});
document.getElementById('btnAck').addEventListener('click', function(){
  withBusy(this, call('signacknowledgment', {signatureName: document.getElementById('ackName').value}).then(function(r){
    msg(r.ok ? 'The acknowledgment is signed and kept with your account.' : r.error, !r.ok);
    refresh();
  }));
});
document.getElementById('btnGen').addEventListener('click', function(){ withBusy(this, genCode()); });
document.getElementById('btnSettings').addEventListener('click', function(){
  withBusy(this, call('adminsettings', {
    bookReaderUrl: document.getElementById('setReader').value,
    gameUrl: document.getElementById('setGame').value
  }).then(function(r){ msg(r.ok ? 'Settings saved.' : r.error, !r.ok); refresh(); }));
});

if (token) { showHome(); } else { showGate(); }
</script>
</body>
</html>`;

/* ------------------------------------------------------------------ */
/* The create-account page (rebuild #7, Joe, 2026-12-21 ~10:45): a    */
/* dedicated page, reached only by the Create an Account button on   */
/* the front page. It carries the account form, the Rights Agreement, */
/* and — directly under the account fields — the coupon field: the   */
/* one place in this house where a coupon is entered.                */
/* Rebuild #8 (Joe, 2026-12-21 ~11:04): once the account stands, this */
/* same page offers the SAVE FINGERPRINT step — the new member sets  */
/* her print as her key in the same visit. An offer, never a wall:   */
/* skipping it leaves password sign-in standing exactly as it was.   */
/* ------------------------------------------------------------------ */

const PAGE_CREATE = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#0a0906">
<meta name="description" content="Create your account at Drexton Forge Writing and Invention LLC — your key to the World of Candomire.">
<title>Drexton Forge — Create Your Account</title>
<style>${DOOR_CSS}</style>
</head>
<body>
<div class="topbar">
  <div class="brand"><div class="b1">DREXTON FORGE</div><div class="b2">Writing and Invention LLC</div></div>
  <div class="nav">
    <a href="https://muse.ai/s/drexton-forge-front-door-2-xvf6xwqqxorsxnh/mUhtpqeJqJWgdlmravoJNfoqS7vj0vIjiWxyEhYayCQ">Front Door</a>
    <a class="keep" href="/">Sign In</a>
  </div>
</div>

<div class="wrap">
  <h1>Create Your Account</h1>
  <p>One account is your key to the World of Candomire — the book, the game, and everything the Forge builds next. Creating it signs the Rights Agreement below.</p>

  <div id="msg" class="msg" role="status" aria-live="polite"></div>

  <div class="panel">
    <label for="caName">Your name</label>
    <input type="text" id="caName" autocomplete="name">
    <label for="caEmail">Email</label>
    <input type="email" id="caEmail" autocomplete="email">
    <div id="caPwWrap">
    <label for="caPw">Password</label>
    <input type="password" id="caPw" autocomplete="new-password">
    <div class="check"><input type="checkbox" id="caShow"><label for="caShow" style="margin:0;text-transform:none;letter-spacing:0;font-size:14px;color:var(--soft);font-family:var(--serif)">Show password</label></div>
    </div>
    <div id="couponRow" style="border-top:1px solid var(--edge2);margin-top:18px;padding-top:6px">
      <label for="caCoupon">Coupon code (if the Forge gave you one)</label>
      <input type="text" id="caCoupon" placeholder="FORGE-XXXX-XXXX-XXXX-XXXX — or your own full name, if the Forge gave you a name coupon">
      <p class="small" style="margin:8px 0 0">This is the one place in the house where a coupon is entered. If the Forge gave you a name coupon, type your full name exactly as the Forge wrote it — the standing it carries lands on your account the moment your account is created. No coupon? Leave this empty.</p>
    </div>
    <h3>The Rights Agreement</h3>
    <div class="agreement" id="rightsText"></div>
    <div class="check">
      <input type="checkbox" id="caRights">
      <label for="caRights" style="margin:0;text-transform:none;letter-spacing:0;font-size:14px;color:var(--soft);font-family:var(--serif)">I have read the Rights Agreement and I sign it by creating my account.</label>
    </div>
    <div class="row"><button id="btnCreate">Create Account &amp; Sign the Agreement</button></div>
    <p class="small" style="margin:12px 0 0">Already have an account? <a href="/">← Back to Sign In</a></p>
  </div>

  <div class="panel hidden" id="fpPanel">
    <h3 style="margin-top:0">Save Your Fingerprint?</h3>
    <p>Your account stands, and you are signed in. One offer before you go in: <strong>save your fingerprint</strong>, and from now on you sign in with your print — no password to type, ever. Touch the button below, then touch your fingerprint sensor when your device asks.</p>
    <p class="small">This is an offer, not a requirement. Skip it and your password sign-in works exactly as it does now — and you can add your fingerprint later, from your account home, whenever you like.</p>
    <div class="row"><button id="btnSaveFingerprint">Save My Fingerprint</button></div>
    <div class="row" style="margin-top:10px"><button class="plain" id="btnSkipFingerprint">Not Now — Take Me In</button></div>
  </div>
</div>

<footer>
  &copy; 2026 Drexton Forge Writing and Invention LLC<br>
  Written by Joseph (Pyra) Lanier and Scarlett Lanier<br>
  Questions? Write to us at <a href="mailto:pyra@drextonforgewritingandinventionllc.com">pyra@drextonforgewritingandinventionllc.com</a><br>
  The Prologue is free, forever.
</footer>

<script>
var RIGHTS_TEXT = [
  "RIGHTS AGREEMENT — Drexton Forge Writing and Invention LLC (terms version rights-v1-2026-12-17).",
  "By creating an account and signing this agreement, you grant Drexton Forge Writing and Invention LLC the right to use the characters and content you create in the World of Candomire — in the books, the game, and the Forge's other works, now and in the future.",
  "This grant gives you no ownership of Drexton Forge Writing and Invention LLC, no share of the company, and no royalties. What you build here belongs to the world it was built in; the Forge may use it without further payment or permission.",
  "Your account, your purchases, and your gifts remain yours as described on this page. The Forge may update these terms; the version you signed is kept with your account."
];
document.getElementById('rightsText').innerHTML = RIGHTS_TEXT.map(function(p){return '<p>'+p+'</p>'}).join('');

var token = localStorage.getItem('df_token') || '';
function msg(text, isErr){
  var m = document.getElementById('msg');
  m.textContent = text || '';
  m.className = 'msg' + (isErr ? ' err' : (text ? ' ok' : ''));
  m.style.display = text ? 'block' : 'none';
  if (text) window.scrollTo({top:0, behavior:'smooth'});
}
function call(action, body){
  return fetch('/api/' + action, {
    method:'POST',
    headers:{'Content-Type':'application/json','X-Session':token},
    body: JSON.stringify(body || {})
  }).then(function(r){ return r.json(); });
}
function withBusy(btn, p){
  if (btn) btn.disabled = true;
  return Promise.resolve(p).then(function(v){ if (btn) btn.disabled = false; return v; },
    function(e){ if (btn) btn.disabled = false; throw e; });
}
function b64urlToBuf(s){ s=String(s).replace(/-/g,'+').replace(/_/g,'/'); while(s.length%4) s+='='; var bin=atob(s); var b=new Uint8Array(bin.length); for(var i=0;i<bin.length;i++) b[i]=bin.charCodeAt(i); return b.buffer; }
function bufToB64url(buf){ var b=new Uint8Array(buf); var s=''; for(var i=0;i<b.length;i++) s+=String.fromCharCode(b[i]); return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,''); }
// Door law (Joe, 2026-12-20, final form): account creation, like every
// sign-in, lands on the HOME PAGE — the Front Door — never anywhere else.
function goHome(){
  call('getsession', {}).then(function(r){
    if (r && r.ok && r.frontDoorUrl){ location.href = r.frontDoorUrl; return; }
    location.href = '/';
  }).catch(function(){ location.href = '/'; });
}
document.getElementById('caShow').addEventListener('change', function(){
  document.getElementById('caPw').type = this.checked ? 'text' : 'password';
});
document.getElementById('btnCreate').addEventListener('click', function(){
  withBusy(this, call('createaccount', {
    name: document.getElementById('caName').value,
    email: document.getElementById('caEmail').value,
    password: document.getElementById('caPw').value,
    rightsAccepted: document.getElementById('caRights').checked,
    couponCode: document.getElementById('caCoupon').value
  }).then(function(r){
    if (!r.ok){ msg(r.error, true); return; }
    token = r.token; localStorage.setItem('df_token', token);
    msg(r.message || 'Your account stands, and the agreement is signed with it. Welcome to the Forge.');
    offerFingerprint();
  }));
});
// Rebuild #8 (Joe, 2026-12-21 ~11:04): the fingerprint save stands on
// this page, offered in the same visit, the moment the account is made
// — the new member sets her print as her key while she is here. An
// OFFER, never a wall: skipping it leaves password sign-in standing
// exactly as it was, and the fingerprint can still be added later,
// from the account home. A device with no passkey support skips the
// offer silently and takes her straight in.
function offerFingerprint(){
  if (!window.PublicKeyCredential){ goHome(); return; }
  var panel = document.getElementById('fpPanel');
  panel.classList.remove('hidden');
  panel.scrollIntoView({behavior:'smooth', block:'center'});
}
document.getElementById('btnSkipFingerprint').addEventListener('click', function(){ goHome(); });
document.getElementById('btnSaveFingerprint').addEventListener('click', function(){
  var btn = this;
  btn.disabled = true;
  var done = function(){ btn.disabled = false; };
  call('passkeyregisterstart', {}).then(function(st){
    if (!st.ok){ done(); msg(st.error, true); return; }
    var opts = st.publicKey;
    opts.challenge = b64urlToBuf(opts.challenge);
    opts.user.id = b64urlToBuf(opts.user.id);
    opts.excludeCredentials = (opts.excludeCredentials || []).map(function(c){ return {type:'public-key', id: b64urlToBuf(c.id)}; });
    navigator.credentials.create({publicKey: opts}).then(function(cred){
      call('passkeyregisterfinish', {
        challengeId: st.challengeId,
        id: bufToB64url(cred.rawId),
        rawId: bufToB64url(cred.rawId),
        type: cred.type,
        label: 'Phone fingerprint',
        response: {
          clientDataJSON: bufToB64url(cred.response.clientDataJSON),
          attestationObject: bufToB64url(cred.response.attestationObject)
        }
      }).then(function(r){
        done();
        if (!r.ok){ msg(r.error, true); return; }
        msg('Your fingerprint is saved. From now on, your print is your key at this door.');
        goHome();
      });
    }).catch(function(){ done(); msg('Saving the fingerprint was cancelled — your account is fine either way. Save it now, or take yourself in without it.', true); });
  }).catch(function(){ done(); msg('The door stumbled. Please try again, or take yourself in without the fingerprint.', true); });
});
</script>
</body>
</html>`;

/* ------------------------------------------------------------------ */
/* The claim page (rebuild #7, Joe, 2026-12-21): the Administrator's  */
/* claim ceremony, on its own page, linked from NOWHERE in the       */
/* house. It stands only until the Administrator's fingerprint is    */
/* laid down — claimstart itself refuses once he stands — and no     */
/* visitor or member ever meets it on a public road.                 */
/* ------------------------------------------------------------------ */

const PAGE_CLAIM = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#0a0906">
<meta name="description" content="The Administrator's claim — Drexton Forge Writing and Invention LLC.">
<title>Drexton Forge — Administrator Claim</title>
<style>${DOOR_CSS}</style>
</head>
<body>
<div class="topbar">
  <div class="brand"><div class="b1">DREXTON FORGE</div><div class="b2">Writing and Invention LLC</div></div>
  <div class="nav">
    <a href="https://muse.ai/s/drexton-forge-front-door-2-xvf6xwqqxorsxnh/mUhtpqeJqJWgdlmravoJNfoqS7vj0vIjiWxyEhYayCQ">Front Door</a>
  </div>
</div>

<div class="wrap">
  <h1>Claim This Door — Administrator</h1>
  <p>This page is linked from nowhere in the house. It stands only until the Administrator's fingerprint is laid down; then the claim closes forever.</p>

  <div id="msg" class="msg" role="status" aria-live="polite"></div>

  <div class="panel">
    <div id="claimBlock">
      <p class="small">Administrator — this account is built on your fingerprint, and the fingerprint comes first. Tap the button and touch the sensor when your phone asks, perhaps twice. Your fingerprint is captured first, and it becomes the lock itself. Then your name, your email, the setup token, and the rights box — and you are in. This account takes no password, and it never will: there is no password box on this page because there is no password.</p>
      <div class="row"><button class="hero" id="btnClaimCapture" type="button">Capture My Fingerprint</button></div>
      <p class="small" id="claimStatus" style="text-align:center;margin:10px 0 0"></p>
    </div>
    <label for="claimName">Your name</label>
    <input type="text" id="claimName" autocomplete="name">
    <label for="claimEmail">Email</label>
    <input type="email" id="claimEmail" autocomplete="email">
    <label for="claimSetup">Setup token (Administrator only)</label>
    <input type="text" id="claimSetup">
    <h3>The Rights Agreement</h3>
    <div class="agreement" id="claimRightsText"></div>
    <div class="check">
      <input type="checkbox" id="claimRights">
      <label for="claimRights" style="margin:0;text-transform:none;letter-spacing:0;font-size:14px;color:var(--soft);font-family:var(--serif)">I have read the Rights Agreement and I sign it by claiming my account.</label>
    </div>
    <div class="row"><button id="btnClaimFinish">Build My Account on My Fingerprint</button></div>
  </div>
</div>

<footer>
  &copy; 2026 Drexton Forge Writing and Invention LLC<br>
  Written by Joseph (Pyra) Lanier and Scarlett Lanier<br>
  Questions? Write to us at <a href="mailto:pyra@drextonforgewritingandinventionllc.com">pyra@drextonforgewritingandinventionllc.com</a><br>
  The Prologue is free, forever.
</footer>

<script>
var RIGHTS_TEXT = [
  "RIGHTS AGREEMENT — Drexton Forge Writing and Invention LLC (terms version rights-v1-2026-12-17).",
  "By creating an account and signing this agreement, you grant Drexton Forge Writing and Invention LLC the right to use the characters and content you create in the World of Candomire — in the books, the game, and the Forge's other works, now and in the future.",
  "This grant gives you no ownership of Drexton Forge Writing and Invention LLC, no share of the company, and no royalties. What you build here belongs to the world it was built in; the Forge may use it without further payment or permission.",
  "Your account, your purchases, and your gifts remain yours as described on this page. The Forge may update these terms; the version you signed is kept with your account."
];
document.getElementById('claimRightsText').innerHTML = RIGHTS_TEXT.map(function(p){return '<p>'+p+'</p>'}).join('');

var token = localStorage.getItem('df_token') || '';
var claimCred = null;
function msg(text, isErr){
  var m = document.getElementById('msg');
  m.textContent = text || '';
  m.className = 'msg' + (isErr ? ' err' : (text ? ' ok' : ''));
  m.style.display = text ? 'block' : 'none';
  if (text) window.scrollTo({top:0, behavior:'smooth'});
}
function call(action, body){
  return fetch('/api/' + action, {
    method:'POST',
    headers:{'Content-Type':'application/json','X-Session':token},
    body: JSON.stringify(body || {})
  }).then(function(r){ return r.json(); });
}
function withBusy(btn, p){
  if (btn) btn.disabled = true;
  return Promise.resolve(p).then(function(v){ if (btn) btn.disabled = false; return v; },
    function(e){ if (btn) btn.disabled = false; throw e; });
}
function b64urlToBuf(s){ s=String(s).replace(/-/g,'+').replace(/_/g,'/'); while(s.length%4) s+='='; var bin=atob(s); var b=new Uint8Array(bin.length); for(var i=0;i<bin.length;i++) b[i]=bin.charCodeAt(i); return b.buffer; }
function bufToB64url(buf){ var b=new Uint8Array(buf); var s=''; for(var i=0;i<b.length;i++) s+=String.fromCharCode(b[i]); return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,''); }
// Door law (Joe, 2026-12-20, final form): the claim, like every
// sign-in, lands on the HOME PAGE — the Front Door — never anywhere else.
function goHome(){
  call('getsession', {}).then(function(r){
    if (r && r.ok && r.frontDoorUrl){ location.href = r.frontDoorUrl; return; }
    location.href = '/';
  }).catch(function(){ location.href = '/'; });
}
document.getElementById('btnClaimCapture').addEventListener('click', function(){
  if (!window.PublicKeyCredential){ msg('This device does not offer passkeys.', true); return; }
  var btn = this;
  btn.disabled = true;
  var done = function(){ btn.disabled = false; };
  call('claimstart', {}).then(function(st){
    if (!st.ok){ done(); msg(st.error, true); return; }
    var pk = Object.assign({}, st.publicKey);
    pk.challenge = b64urlToBuf(st.publicKey.challenge);
    pk.user = Object.assign({}, st.publicKey.user, { id: b64urlToBuf(st.publicKey.user.id) });
    pk.excludeCredentials = (st.publicKey.excludeCredentials || []).map(function(c){ return { type: 'public-key', id: b64urlToBuf(c.id) }; });
    navigator.credentials.create({ publicKey: pk }).then(function(cred){
      claimCred = {
        challengeId: st.challengeId,
        id: cred.id, rawId: bufToB64url(cred.rawId), type: cred.type,
        response: {
          clientDataJSON: bufToB64url(cred.response.clientDataJSON),
          attestationObject: bufToB64url(cred.response.attestationObject)
        }
      };
      done();
      document.getElementById('claimStatus').textContent = 'Your fingerprint is captured — it is your lock now. Fill in your name and email, paste the setup token, tick the rights box, and tap the button below. Boom: you are in.';
      msg('Your fingerprint is captured. Now the name, the token, and the rights box.');
    }).catch(function(){ done(); msg('Capturing the fingerprint was cancelled. Tap the button to try again.', true); });
  }).catch(function(){ done(); msg('The door stumbled. Please try again.', true); });
});
document.getElementById('btnClaimFinish').addEventListener('click', function(){
  if (!claimCred){
    msg('First, capture your fingerprint — tap "Capture My Fingerprint" at the top of this panel.', true);
    var capBtn = document.getElementById('btnClaimCapture');
    if (capBtn && capBtn.scrollIntoView) capBtn.scrollIntoView({ block: 'center' });
    return;
  }
  withBusy(this, call('claimfinish', {
    challengeId: claimCred.challengeId, id: claimCred.id, rawId: claimCred.rawId, type: claimCred.type,
    response: claimCred.response,
    name: document.getElementById('claimName').value,
    email: document.getElementById('claimEmail').value,
    rightsAccepted: document.getElementById('claimRights').checked,
    setupToken: document.getElementById('claimSetup').value
  }).then(function(r){
    if (!r.ok){ msg(r.error, true); return; }
    token = r.token; localStorage.setItem('df_token', token);
    claimCred = null;
    msg('Boom — you are in, Administrator. Your fingerprint is the lock of this door, and it is the only key.');
    goHome();
  }));
});
</script>
</body>
</html>`;

loadData();
if (require.main === module) {
  server.listen(PORT, () => {
    console.log(`Drexton Forge Account Door listening on :${PORT} (data: ${DATA_FILE})`);
  });
}
module.exports = { server, api, _db: () => DB, _load: loadData, _save: saveData, _hashSecret: hashSecret, _emptyData: emptyData, _uid: uid, _nowIso: nowIso };
