#!/usr/bin/env node
/*
 * End-to-end battery for the domain-host Account Door.
 * Boots the real server against a throwaway database and walks the whole
 * website as Scarlet (her own key) and as test members. Prints one line
 * per check: PASS or FAIL with the evidence. Exit 1 if anything fails.
 */
'use strict';
const { spawn, execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const DIR = __dirname;
const TEST_DATA = path.join(DIR, 'test-data.json');
const PORT = 18777;
const BASE = `http://127.0.0.1:${PORT}`;
const SETUP_TOKEN = 'test-setup-token-123';

const results = [];
function check(name, cond, evidence) {
  results.push({ name, pass: !!cond, evidence: evidence || '' });
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${evidence ? ' — ' + evidence : ''}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* ------------------------------------------------------------------ */
/* Passkey test rig: a software authenticator holding a real P-256     */
/* keypair, building real WebAuthn responses, so the battery exercises */
/* the shipped verification code exactly as a phone would.             */
/* ------------------------------------------------------------------ */
const cryptoT = require('crypto');
const RP_ID = 'account.drextonforgewritingandinventionllc.com';
const ORIGIN = 'https://account.drextonforgewritingandinventionllc.com';
const b64url = (buf) => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

function cborHead(major, n) {
  const m = major << 5;
  if (n < 24) return Buffer.from([m | n]);
  if (n < 256) return Buffer.from([m | 24, n]);
  if (n < 65536) { const b = Buffer.alloc(3); b[0] = m | 25; b.writeUInt16BE(n, 1); return b; }
  const b = Buffer.alloc(5); b[0] = m | 26; b.writeUInt32BE(n, 1); return b;
}
function cborEncode(v) {
  if (typeof v === 'number') return v >= 0 ? cborHead(0, v) : cborHead(1, -1 - v);
  if (typeof v === 'string') { const b = Buffer.from(v, 'utf8'); return Buffer.concat([cborHead(3, b.length), b]); }
  if (Buffer.isBuffer(v)) return Buffer.concat([cborHead(2, v.length), v]);
  if (Array.isArray(v)) return Buffer.concat([cborHead(4, v.length), ...v.map(cborEncode)]);
  if (v instanceof Map) {
    const parts = [cborHead(5, v.size)];
    for (const [k, val] of v) parts.push(cborEncode(k), cborEncode(val));
    return Buffer.concat(parts);
  }
  throw new Error('cborEncode: unsupported value');
}
function makeAuthenticator() {
  const pair = cryptoT.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = pair.publicKey.export({ format: 'jwk' });
  const credentialId = cryptoT.randomBytes(32);
  const cose = cborEncode(new Map([
    [1, 2], [3, -7], [-1, 1],
    [-2, Buffer.from(jwk.x, 'base64url')],
    [-3, Buffer.from(jwk.y, 'base64url')],
  ]));
  return { privateKey: pair.privateKey, credentialId, cose, signCount: 0 };
}
function clientData(type, challenge) {
  return Buffer.from(JSON.stringify({ type, challenge, origin: ORIGIN, crossOrigin: false }), 'utf8');
}
function attestationFor(auth, challenge) {
  const rpIdHash = cryptoT.createHash('sha256').update(RP_ID).digest();
  const ctr = Buffer.alloc(4); ctr.writeUInt32BE(auth.signCount, 0);
  const credLen = Buffer.alloc(2); credLen.writeUInt16BE(auth.credentialId.length, 0);
  const authData = Buffer.concat([
    rpIdHash, Buffer.from([0x01 | 0x04 | 0x40]), ctr,
    Buffer.alloc(16), credLen, auth.credentialId, auth.cose,
  ]);
  const attObj = cborEncode(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
  return {
    id: b64url(auth.credentialId), rawId: b64url(auth.credentialId), type: 'public-key',
    response: {
      clientDataJSON: b64url(clientData('webauthn.create', challenge)),
      attestationObject: b64url(attObj),
    },
  };
}
function assertionFor(auth, challenge, opts = {}) {
  const counter = opts.counter !== undefined ? opts.counter : ++auth.signCount;
  const rpIdHash = cryptoT.createHash('sha256').update(RP_ID).digest();
  const ctr = Buffer.alloc(4); ctr.writeUInt32BE(counter, 0);
  const authData = Buffer.concat([rpIdHash, Buffer.from([0x01 | 0x04]), ctr]);
  const cd = clientData('webauthn.get', opts.challengeOverride || challenge);
  const signed = Buffer.concat([authData, cryptoT.createHash('sha256').update(cd).digest()]);
  const signature = cryptoT.sign('sha256', signed, { key: opts.signKey || auth.privateKey, dsaEncoding: 'der' });
  return {
    id: b64url(auth.credentialId), rawId: b64url(auth.credentialId), type: 'public-key',
    response: {
      clientDataJSON: b64url(cd),
      authenticatorData: b64url(authData),
      signature: b64url(signature),
      userHandle: null,
    },
  };
}

async function call(action, body, token) {
  const r = await fetch(`${BASE}/api/${action}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Session': token || '' },
    body: JSON.stringify(body || {}),
  });
  return r.json();
}

(async () => {
  // Seed a throwaway database exactly as the shipped one is seeded.
  try { fs.unlinkSync(TEST_DATA); } catch {}
  execFileSync('node', [path.join(DIR, 'seed.js')], {
    env: { ...process.env, DATA_FILE: TEST_DATA }, stdio: 'pipe',
  });
  const key = fs.readFileSync(path.join(DIR, '..', 'SCARLET_ADMIN_KEY.txt'), 'utf8').trim();

  const server = spawn('node', [path.join(DIR, 'server.js')], {
    env: { ...process.env, PORT: String(PORT), DATA_FILE: TEST_DATA, SETUP_TOKEN },
    stdio: 'pipe',
  });
  let serverLog = '';
  server.stdout.on('data', (d) => { serverLog += d; });
  server.stderr.on('data', (d) => { serverLog += d; });

  try {
    // Wait for health.
    let up = false;
    for (let i = 0; i < 50 && !up; i++) {
      try { const h = await (await fetch(`${BASE}/health`)).json(); up = h.ok; } catch { await sleep(200); }
    }
    check('server boots and answers /health', up, serverLog.trim().split('\n')[0] || '');

    // The gate page: price sheet, Cash App instruction, footer, no personal data.
    const html = await (await fetch(`${BASE}/`)).text();
    check('gate shows the price sheet', html.includes('$10.29 total') && html.includes('Game Master') && html.includes('$15 / month'));
    check('gate shows the Cash App payment instruction', html.includes('$DrextonForge') && html.includes('Cash App'));
    check('gate footer is the settled four lines', html.includes('Drexton Forge Writing and Invention LLC') && html.includes('Written by Joseph (Pyra) Lanier and Scarlett Lanier') && html.includes('The Prologue is free, forever.'));
    check('gate carries no personal information', !/Port Huron|ejackson|mrjackson/i.test(html));
    // Joe's final pricing ruling (2026-12-20 ~02:30) + his ADV-02 tap
    // (~02:59): the monthly Player subscription does NOT carry the
    // novels; a Player Lifetime pass DOES. The superseded "Player gets
    // the book" wording must never come back.
    check('price sheet states the settled model (novels apart; a lifetime pass carries the book)',
      html.includes('everything except the novels') && html.includes('includes the book as well') && !html.includes('and the book — listen on the site anytime'));

    const gate = await call('getgatestate');
    check('gate state: no Administrator claimed yet', gate.ok && gate.hasAccounts === false);

    // Account creation refused without the rights agreement.
    let r = await call('createaccount', { name: 'No Rights', email: 'norights@example.invalid', password: 'password123', rightsAccepted: false });
    check('create account without rights agreement is refused', !r.ok && /rights agreement/i.test(r.error), r.error);

    // First account without the setup token is refused (the door cannot be stolen).
    r = await call('createaccount', { name: 'Stranger', email: 'stranger@example.invalid', password: 'password123', rightsAccepted: true });
    check('first account without setup token is refused', !r.ok && /setup token/i.test(r.error), r.error);

    // The Administrator claims the door with the setup token.
    r = await call('createaccount', { name: 'Test Administrator', email: 'admin@example.invalid', rightsAccepted: true, setupToken: SETUP_TOKEN });
    check('Administrator claims the door with the setup token — and NO password (Joe, 2026-12-20: username, then fingerprint)', r.ok && r.account.role === 'administrator');
    const adminToken = r.token;

    // A plain member joins.
    r = await call('createaccount', { name: 'Test Member', email: 'member@example.invalid', password: 'memberpass123', rightsAccepted: true });
    check('member account created', r.ok && r.account.role === 'member');
    const memberToken = r.token;

    // Redemption before the acknowledgment is refused.
    r = await call('redeemgiftcode', { code: 'FORGE-AAAA-AAAA-AAAA-AAAA' }, memberToken);
    check('redeem before acknowledgment is refused', !r.ok && /acknowledgment/i.test(r.error), r.error);

    // The member signs the acknowledgment with a typed signature.
    r = await call('signacknowledgment', { signatureName: 'Test Member' }, memberToken);
    check('member signs the work-in-progress acknowledgment', r.ok && r.acknowledgment.signatureName === 'Test Member');

    // Scarlet signs in AS SCARLET, with her own key.
    r = await call('signin', { identifier: 'Scarlet', password: key });
    check('Scarlet signs in with her own key', r.ok && r.account.role === 'administrator-scarlet', r.ok ? r.account.name : r.error);
    const scarletToken = r.token;

    // A wrong key is refused.
    r = await call('signin', { identifier: 'Scarlet', password: 'not-the-key' });
    check('a wrong key for Scarlet is refused', !r.ok);

    // Non-admin cannot mint codes; a bogus session cannot either.
    r = await call('creategiftcode', { personName: 'Test Member', grant: 'BOOK' }, memberToken);
    check('member minting a gift code is refused', !r.ok && /Only the Administrator/i.test(r.error), r.error);
    r = await call('creategiftcode', { personName: 'Test Member', grant: 'BOOK' }, 'bogus-token');
    check('bogus session minting a gift code is refused', !r.ok);

    // Scarlet mints a BOOK code for the member.
    r = await call('creategiftcode', { personName: 'Test Member', grant: 'BOOK' }, scarletToken);
    check('Scarlet mints a BOOK gift code', r.ok && /^FORGE(-[A-HJ-NP-Z2-9]{4}){4}$/.test(r.giftCode.code), r.ok ? r.giftCode.code : r.error);
    const bookCode = r.giftCode.code;

    // The member redeems it: entitlement written, book served.
    r = await call('redeemgiftcode', { code: bookCode }, memberToken);
    check('member redeems the BOOK code', r.ok && r.grant === 'BOOK', r.message || r.error);
    r = await call('getsession', {}, memberToken);
    check('entitled member is served the book (Reader link present)', r.ok && r.hasBook && !!r.bookReaderUrl, r.bookReaderUrl ? 'reader link served' : 'no link');

    // Same code twice: already used, nothing more granted.
    r = await call('redeemgiftcode', { code: bookCode }, memberToken);
    check('the same code twice is refused as already used', !r.ok && /already been used/i.test(r.error), r.error);

    // A second BOOK code for the same member: refused WITHOUT consuming.
    r = await call('creategiftcode', { personName: 'Test Member', grant: 'BOOK' }, scarletToken);
    const bookCode2 = r.giftCode.code;
    r = await call('redeemgiftcode', { code: bookCode2 }, memberToken);
    check('a duplicate-grant code is refused without being consumed', !r.ok && r.notConsumed === true, r.error);
    r = await call('getsession', {}, scarletToken);
    const c2 = r.giftCodes.find((c) => c.code === bookCode2);
    check('the refused code still stands unredeemed in the admin list', c2 && c2.status === 'unredeemed', c2 ? c2.status : 'missing');

    // Revoke it; redemption then reads as withdrawn.
    r = await call('revokegiftcode', { code: bookCode2 }, scarletToken);
    check('Scarlet revokes the unredeemed code', r.ok && r.giftCode.status === 'revoked');
    r = await call('redeemgiftcode', { code: bookCode2 }, memberToken);
    check('a revoked code redeems as withdrawn', !r.ok && /withdrawn/i.test(r.error), r.error);

    // Unknown code: plain answer.
    r = await call('redeemgiftcode', { code: 'FORGE-ZZZZ-ZZZZ-ZZZZ-ZZZZ' }, memberToken);
    check('an unknown code gets the plain no-match answer', !r.ok && /match any gift/i.test(r.error), r.error);

    // Revoking a redeemed code is refused with the plain explanation.
    r = await call('revokegiftcode', { code: bookCode }, scarletToken);
    check('revoking a redeemed code is refused', !r.ok && /already been redeemed/i.test(r.error), r.error);

    // Geneva's pending entry: one action generates her Player Lifetime code.
    r = await call('getsession', {}, scarletToken);
    const geneva = r.pendingRecipients.find((p) => p.name === 'Geneva');
    check('Geneva stands as a pending gift entry', !!geneva);
    r = await call('creategiftcode', { pendingId: geneva.id }, scarletToken);
    check('Geneva\u2019s pending entry generates her Player Lifetime code', r.ok && r.giftCode.grant === 'PLAYER_LIFETIME' && r.giftCode.personName === 'Geneva', r.ok ? r.giftCode.code : r.error);
    const genevaCode = r.giftCode.code;
    r = await call('getsession', {}, scarletToken);
    check('Geneva leaves the pending list once fulfilled (Brett remains)', !r.pendingRecipients.some((p) => p.name === 'Geneva') && r.pendingRecipients.some((p) => p.name === 'Brett'));

    // A second member redeems Geneva's code: Player — game AND book.
    r = await call('createaccount', { name: 'Second Member', email: 'second@example.invalid', password: 'secondpass123', rightsAccepted: true });
    const secondToken = r.token;
    await call('signacknowledgment', { signatureName: 'Second Member' }, secondToken);
    r = await call('redeemgiftcode', { code: genevaCode }, secondToken);
    check('second member redeems the Player Lifetime code', r.ok && r.grant === 'PLAYER_LIFETIME');
    r = await call('getsession', {}, secondToken);
    check('Player standing opens the game AND the book (tonight\u2019s ruling)', r.ok && r.hasPlayer && r.hasBook && !!r.gameUrl && !!r.bookReaderUrl);

    // A member with nothing is served neither link.
    r = await call('createaccount', { name: 'Third Member', email: 'third@example.invalid', password: 'thirdpass123', rightsAccepted: true });
    const thirdToken = r.token;
    r = await call('getsession', {}, thirdToken);
    check('a member with no gifts is served neither the book nor the game link', r.ok && !r.hasBook && r.bookReaderUrl === '' && r.gameUrl === '');

    // Settings: member refused; Scarlet can set the Reader link (lockdown value).
    r = await call('adminsettings', { bookReaderUrl: 'https://example.invalid/rotated-reader' }, memberToken);
    check('a member changing door settings is refused', !r.ok);
    r = await call('adminsettings', { bookReaderUrl: 'https://example.invalid/rotated-reader' }, scarletToken);
    check('Scarlet can set the single Book Reader link value', r.ok && r.settings.bookReaderUrl.includes('rotated-reader'));
    r = await call('adminsettings', { bookReaderUrl: 'https://muse.ai/s/book-reader-the-world-of-candomire-xhn6xexf1xvxoxcxuh/NqFsGEQ2w8kyTnQYIqh_3ATDYM7t2ZiEru7J-Z4cOjY' }, scarletToken);
    check('Reader link restored to the current public link', r.ok);

    // Sign-out writes the ledger duration; the ledger tells the whole story.
    await call('signout', {}, memberToken);
    r = await call('adminledger', {}, scarletToken);
    const scarletRow = r.summary.find((x) => x.name === 'Scarlet');
    const memberRow = r.summary.find((x) => x.name === 'Test Member');
    check('the sign-in ledger records Scarlet\u2019s own sign-in', r.ok && scarletRow && scarletRow.signinCount >= 1, scarletRow ? `sign-ins: ${scarletRow.signinCount}` : 'missing');
    check('the ledger records who, how often, and where', !!(memberRow && memberRow.signinCount >= 1 && memberRow.lastWhere && memberRow.lastWhere.includes('Account Door')), memberRow ? memberRow.lastWhere : 'missing');
    const signoutEntry = r.entries.find((e) => e.event === 'signout' && e.name === 'Test Member');
    check('the ledger records how long (sign-out duration)', !!signoutEntry && typeof signoutEntry.durationSec === 'number', signoutEntry ? `${signoutEntry.durationSec}s` : 'missing');
    r = await call('adminledger', {}, thirdToken);
    check('a member reading the ledger is refused', !r.ok);

    // Password reset: admin-only, name+email must match the Administrator account.
    r = await call('resetpassword', { email: 'admin@example.invalid', name: 'Test Administrator', password: 'newadminpass1' }, memberToken);
    check('a member resetting the Administrator password is refused', !r.ok);
    r = await call('resetpassword', { email: 'wrong@example.invalid', name: 'Test Administrator', password: 'newadminpass1' }, scarletToken);
    check('a reset with a mismatched email is refused', !r.ok);
    r = await call('resetpassword', { email: 'admin@example.invalid', name: 'Test Administrator', password: 'newadminpass1' }, scarletToken);
    check('the password-reset path is closed even for Scarlet (door law)', !r.ok && /fingerprint/i.test(r.error), r.error);
    r = await call('signin', { identifier: 'admin@example.invalid', password: 'newadminpass1' });
    check('a wrong Administrator password is refused (no password opens his door, ever)', !r.ok && /fingerprint/i.test(r.error), r.error);

    /* ---- Passkeys: Joe's back door, Scarlet's door, the member's key ---- */
    // The member signed out earlier; the front door keeps password sign-in,
    // so the member signs back in to hold a live session for registration.
    r = await call('signin', { identifier: 'member@example.invalid', password: 'memberpass123' });
    const memberLive = r.token;
    check('member signs back in with a password (front door unchanged)', r.ok && !!memberLive);

    // Registration start without a session is refused.
    r = await call('passkeyregisterstart', {});
    check('passkey registration without a session is refused', !r.ok, r.error);

    // A member registers a passkey (round-trip), as a discoverable credential.
    const memberAuth = makeAuthenticator();
    r = await call('passkeyregisterstart', {}, memberLive);
    const mStart = r;
    check('member passkey registration begins (resident credential required)', r.ok && !!r.challengeId && r.publicKey.authenticatorSelection.residentKey === 'required' && r.publicKey.authenticatorSelection.userVerification === 'required');
    r = await call('passkeyregisterfinish', { challengeId: mStart.challengeId, ...attestationFor(memberAuth, mStart.publicKey.challenge) }, memberLive);
    check('member registers a passkey', r.ok && !!r.passkey, r.ok ? r.passkey.label : r.error);

    // getsession lists the registered passkey.
    r = await call('getsession', {}, memberLive);
    check('the member\u2019s session lists the registered passkey', r.ok && Array.isArray(r.passkeys) && r.passkeys.length === 1, r.passkeys ? `${r.passkeys.length} passkey(s)` : 'none listed');

    // Member passkey sign-in round-trip issues a working session.
    r = await call('passkeyauthstart', { identifier: 'member@example.invalid' });
    const mAuthStart = r;
    r = await call('passkeyauthfinish', { challengeId: mAuthStart.challengeId, ...assertionFor(memberAuth, mAuthStart.publicKey.challenge) });
    check('member signs in with the passkey', r.ok && !!r.token, r.ok ? r.account.email : r.error);
    const memberPkToken = r.token;
    r = await call('getsession', {}, memberPkToken);
    check('the passkey session is the member\u2019s own', r.ok && r.account.email === 'member@example.invalid' && r.account.role === 'member');

    // Joe's back door: the gate's passkey flow reads no name and no password.
    const pageHtml = await (await fetch(`${BASE}/`)).text();
    check('the gate\u2019s passkey sign-in asks for no name and no password', pageHtml.includes("call('passkeyauthstart', {})") && pageHtml.includes('btnPasskeySignIn'));

    // No-password law (Joe, 2026-12-20 ~14:46, final form): the
    // Administrator's account is built with no password at all — username,
    // then fingerprint. Before the fingerprint lands, NO password opens
    // his door; the claim session is the only road to the fingerprint step.
    r = await call('signin', { identifier: 'admin@example.invalid', password: 'adminpass123' });
    check('no password opens the Administrator door before the fingerprint — not even a plausible one', !r.ok && /fingerprint/i.test(r.error), r.error);
    r = await call('signin', { identifier: 'admin@example.invalid', password: '' });
    check('an empty password is refused for the Administrator too', !r.ok, r.error);

    // The Administrator registers his fingerprint on the claim session.
    const joeAuth = makeAuthenticator();
    r = await call('passkeyregisterstart', {}, adminToken);
    const jStart = r;
    r = await call('passkeyregisterfinish', { challengeId: jStart.challengeId, ...attestationFor(joeAuth, jStart.publicKey.challenge) }, adminToken);
    check('the Administrator registers his fingerprint passkey', r.ok && !!r.passkey, r.ok ? r.passkey.label : r.error);

    // Usernameless: auth start with NO identifier — discoverable credential.
    r = await call('passkeyauthstart', {});
    const jAuthStart = r;
    check('Joe\u2019s sign-in begins with no name at all (discoverable credential)', r.ok && Array.isArray(r.publicKey.allowCredentials) && r.publicKey.allowCredentials.length === 0);
    r = await call('passkeyauthfinish', { challengeId: jAuthStart.challengeId, ...assertionFor(joeAuth, jAuthStart.publicKey.challenge) });
    check('one fingerprint touch signs Joe in AS ADMINISTRATOR', r.ok && r.account.role === 'administrator', r.ok ? r.account.role : r.error);
    const joePkToken = r.token;
    const joeAcctId = r.account.id;

    // Wrong challenge fails closed.
    r = await call('passkeyauthstart', { identifier: 'member@example.invalid' });
    const wStart = r;
    r = await call('passkeyauthfinish', { challengeId: wStart.challengeId, ...assertionFor(memberAuth, wStart.publicKey.challenge, { challengeOverride: 'wrong-challenge-value' }) });
    check('a wrong challenge fails closed', !r.ok, r.error);

    // Replayed assertion (same challenge twice) fails closed.
    r = await call('passkeyauthstart', { identifier: 'member@example.invalid' });
    const rpStart = r;
    const rpAssertion = assertionFor(memberAuth, rpStart.publicKey.challenge);
    const memberStoredCount = memberAuth.signCount;
    r = await call('passkeyauthfinish', { challengeId: rpStart.challengeId, ...rpAssertion });
    const replayFirstOk = r.ok;
    r = await call('passkeyauthfinish', { challengeId: rpStart.challengeId, ...rpAssertion });
    check('a replayed assertion fails closed', replayFirstOk && !r.ok, r.error);

    // Tampered signature fails closed.
    const otherAuth = makeAuthenticator();
    r = await call('passkeyauthstart', { identifier: 'member@example.invalid' });
    const tStart = r;
    r = await call('passkeyauthfinish', { challengeId: tStart.challengeId, ...assertionFor(memberAuth, tStart.publicKey.challenge, { signKey: otherAuth.privateKey }) });
    check('a tampered signature fails closed', !r.ok, r.error);

    // Cloned sign-count (a counter the door has already seen) fails closed.
    r = await call('passkeyauthstart', { identifier: 'member@example.invalid' });
    const cStart = r;
    r = await call('passkeyauthfinish', { challengeId: cStart.challengeId, ...assertionFor(memberAuth, cStart.publicKey.challenge, { counter: memberStoredCount }) });
    check('a cloned sign-count fails closed', !r.ok, r.error);

    // Expired challenge fails closed (second instance, 50 ms challenge TTL).
    const server2 = spawn('node', [path.join(DIR, 'server.js')], {
      env: { ...process.env, PORT: '18778', DATA_FILE: TEST_DATA, SETUP_TOKEN, WEBAUTHN_CHALLENGE_TTL_MS: '50' },
      stdio: 'pipe',
    });
    try {
      let up2 = false;
      for (let i = 0; i < 50 && !up2; i++) {
        try { const h = await (await fetch('http://127.0.0.1:18778/health')).json(); up2 = h.ok; } catch { await sleep(200); }
      }
      const call2 = async (action, body, token) => {
        const rr = await fetch(`http://127.0.0.1:18778/api/${action}`, {
          method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Session': token || '' },
          body: JSON.stringify(body || {}),
        });
        return rr.json();
      };
      let r2 = await call2('passkeyregisterstart', {}, memberLive);
      const xStart = r2;
      await sleep(250);
      r2 = await call2('passkeyregisterfinish', { challengeId: xStart.challengeId, ...attestationFor(makeAuthenticator(), xStart.publicKey.challenge) }, memberLive);
      check('an expired challenge fails closed', up2 && !r2.ok, r2.error || 'second instance did not boot');
    } finally { server2.kill(); }

    // Auth start for an account with no passkey fails closed.
    r = await call('passkeyauthstart', { identifier: 'third@example.invalid' });
    check('sign-in start for an account with no passkey fails closed', !r.ok, r.error);

    /* Door law (Joe, 2026-12-20): each back door opens for its holder alone. */
    // Joe's door — the old password is refused even though it was once right.
    r = await call('signin', { identifier: 'admin@example.invalid', password: 'adminpass123' });
    check('Joe\u2019s door: even the once-correct password is refused', !r.ok && /fingerprint/i.test(r.error), r.error);
    // Joe's door — no recovery road: the reset path stays closed.
    r = await call('resetpassword', { email: 'admin@example.invalid', name: 'Test Administrator', password: 'whatever123' }, scarletToken);
    check('Joe\u2019s door: the reset path stays closed (no recovery road in)', !r.ok && /no password to reset/i.test(r.error), r.error);
    // Joe's door — Scarlet's key does not open it.
    r = await call('signin', { identifier: 'admin@example.invalid', password: key });
    check('Joe\u2019s door: Scarlet\u2019s key does not open it', !r.ok, r.error);
    // Joe's door — no password exists for the Administrator anymore.
    const dbNow = JSON.parse(fs.readFileSync(TEST_DATA, 'utf8'));
    const adminRow = dbNow.accounts.find((a) => a.role === 'administrator');
    check('Joe\u2019s door: no password exists for the Administrator anymore', !!adminRow && adminRow.passHash === 'passkey-only' && adminRow.authType === 'passkey', adminRow ? `authType=${adminRow.authType}` : 'administrator row missing');

    // Scarlet's door — Joe's fingerprint lands in Joe's account, never hers.
    r = await call('getsession', {}, joePkToken);
    check('Scarlet\u2019s door: Joe\u2019s fingerprint opens Joe\u2019s account only', r.ok && r.account.id === joeAcctId && r.account.role === 'administrator');
    // Scarlet's door — a member's password does not open it.
    r = await call('signin', { identifier: 'Scarlet', password: 'memberpass123' });
    check('Scarlet\u2019s door: a member\u2019s password does not open it', !r.ok);
    // Scarlet's door — her own key still opens it, as herself.
    r = await call('signin', { identifier: 'Scarlet', password: key });
    check('Scarlet\u2019s door: her own key still opens it, as Administrator Scarlet', r.ok && r.account.role === 'administrator-scarlet');

    /* ---- ADV fixes (2026-12-20): the poisoned-name run (suite D20),
     * the flood throttles (ADV-03). These checks are PERMANENT: the
     * tickets close only while they keep passing. ---- */
    // D20 fixtures: an account name, a signature, a passkey label, and a
    // gift person-name, each carrying a script payload. The payloads are
    // stored raw — they are data; the crime would be rendering them raw.
    const P_NAME = '<img src=x onerror=alert(1)>';
    const P_SIG = '<svg onload=alert(2)>';
    const P_LABEL = '<script>alert(3)</script>';
    const P_PERSON = '<img src=x onerror=alert(4)>';
    r = await call('createaccount', { name: P_NAME, email: 'poison@example.invalid', password: 'poisonpass123', rightsAccepted: true });
    const poisonToken = r.token;
    check('D20: the poisoned-name account stands in the record (probe fixture)', r.ok && r.account.name === P_NAME, r.ok ? 'payload stored raw, as data' : r.error);
    await call('signacknowledgment', { signatureName: P_SIG }, poisonToken);
    const poisonAuth = makeAuthenticator();
    r = await call('passkeyregisterstart', {}, poisonToken);
    const pStart = r;
    r = await call('passkeyregisterfinish', { challengeId: pStart.challengeId, label: P_LABEL, ...attestationFor(poisonAuth, pStart.publicKey.challenge) }, poisonToken);
    check('D20: the poisoned passkey label stands in the record', r.ok && r.passkey.label === P_LABEL, r.ok ? 'label stored raw, as data' : r.error);
    r = await call('creategiftcode', { personName: P_PERSON, grant: 'BOOK' }, scarletToken);
    check('D20: the poisoned gift person-name stands in the record', r.ok && r.giftCode.personName === P_PERSON, r.ok ? 'person name stored raw, as data' : r.error);

    // Drive the served page's OWN script in a stub DOM wired to this
    // server, signed in, and read the HTML it builds — the render proof,
    // not a claim about the code.
    const vm = require('vm');
    const scriptMatch = pageHtml.match(/<script>([\s\S]*)<\/script>/);
    // The served script must PARSE — string-presence checks cannot see a
    // dead page. (Found 2026-12-20 by this lane's render drive: the
    // template literal had eaten two regex backslashes in bufToB64url,
    // and the shipped script threw a SyntaxError in any browser.)
    let parseError = '';
    try { new vm.Script(scriptMatch[1]); } catch (e) { parseError = e.message; }
    check('the served page script parses clean (no dead page)', !parseError, parseError || 'compiles as served');
    function drivePage(asToken, readyIds) {
      return new Promise((resolve) => {
        const els = {};
        const swallow = () => {};
        process.on('unhandledRejection', swallow);
        const finish = (v) => { process.removeListener('unhandledRejection', swallow); resolve(v); };
        function makeEl(id) {
          return { id, style: {}, value: '', checked: false, disabled: false, textContent: '', innerHTML: '',
            classList: { add() {}, remove() {}, toggle() {} }, addEventListener() {}, getAttribute() { return ''; }, setAttribute() {} };
        }
        const documentStub = { getElementById(id) { return els[id] || (els[id] = makeEl(id)); }, querySelectorAll() { return []; } };
        const ctx = {
          document: documentStub,
          localStorage: { getItem: (k) => (k === 'df_token' ? asToken : null), setItem() {}, removeItem() {} },
          window: { scrollTo() {} }, navigator: {},
          fetch: (u, o) => fetch(BASE + u, o),
          console, setTimeout, clearTimeout,
        };
        vm.createContext(ctx);
        try { vm.runInContext(scriptMatch[1], ctx); } catch (e) { /* a boot failure shows below as empty renders */ }
        const t0 = Date.now();
        (function poll() {
          const ready = readyIds.every((id) => els[id] && els[id].innerHTML);
          if (ready || Date.now() - t0 > 5000) finish(els);
          else setTimeout(poll, 100);
        })();
      });
    }
    const adminEls = await drivePage(adminToken, ['members', 'codeList', 'ledger']);
    check('D20: the members screen renders the poisoned name ESCAPED',
      adminEls.members.innerHTML.includes('&lt;img') && !adminEls.members.innerHTML.includes('<img src=x onerror'),
      'payload arrives as text in the Administrator\u2019s members list');
    check('D20: the gift-code screen renders the poisoned person name ESCAPED',
      adminEls.codeList.innerHTML.includes('&lt;img') && !adminEls.codeList.innerHTML.includes('<img src=x onerror'),
      'payload arrives as text in the Administrator\u2019s code list');
    check('D20: the sign-in ledger renders the poisoned name ESCAPED',
      adminEls.ledger.innerHTML.includes('&lt;img') && !adminEls.ledger.innerHTML.includes('<img src=x onerror'),
      'payload arrives as text in the Administrator\u2019s ledger');
    const memberEls = await drivePage(poisonToken, ['passkeyList']);
    check('D20: the passkey label renders ESCAPED in its owner\u2019s list',
      memberEls.passkeyList.innerHTML.includes('&lt;script&gt;') && !memberEls.passkeyList.innerHTML.includes('<script>alert(3)'),
      'label arrives as text, never as a script tag');
    check('D20: the acknowledgment signature renders as TEXT, never markup',
      memberEls.ackDone.textContent.includes(P_SIG) && !memberEls.ackDone.innerHTML.includes('<svg'),
      'signature is carried by textContent only');
    check('D20: the minted-code panel escapes the person name (sink wiring)',
      pageHtml.includes('function esc(') && pageHtml.includes('esc(r.giftCode.personName)') && pageHtml.includes('esc(c.personName)') && pageHtml.includes('esc(m.name)') && pageHtml.includes('esc(p.label)'),
      'every user-carried sink routes through esc()');

    // ADV-03: flood account creation — throttled, and the door stays up.
    let floodOk = 0, floodRefusal = '';
    for (let i = 0; i < 25 && !floodRefusal; i++) {
      const fr = await call('createaccount', { name: 'Flood ' + i, email: 'flood' + i + '@example.invalid', password: 'floodpass123', rightsAccepted: true });
      if (fr.ok) floodOk++;
      else if (/too many/i.test(fr.error || '')) floodRefusal = fr.error;
    }
    check('ADV-03: account creation is throttled under a flood', !!floodRefusal && floodOk <= 6, floodRefusal || `no refusal after ${floodOk} creations`);
    const healthAfter = await (await fetch(`${BASE}/health`)).json();
    r = await call('signin', { identifier: 'member@example.invalid', password: 'memberpass123' });
    check('ADV-03: the door still answers and signs in after the flood', healthAfter.ok && r.ok);

    // ADV-03: flood passkey starts — live ceremonies per account capped.
    let startOk = 0, startRefusal = '';
    for (let i = 0; i < 8 && !startRefusal; i++) {
      const sr = await call('passkeyauthstart', { identifier: 'member@example.invalid' });
      if (sr.ok) startOk++;
      else if (/too many/i.test(sr.error || '')) startRefusal = sr.error;
    }
    check('ADV-03: passkey starts are capped per account under a flood', !!startRefusal && startOk <= 5, startRefusal || `${startOk} ceremonies left standing open`);

    /* ---- Joe's coupon law (2026-12-10, reaffirmed 2026-12-20): for
     * Geneva and Brett the coupon IS their own full name. This phase
     * runs against a FRESH seeded database, because the phase above
     * fulfills Geneva's pending entry the FORGE way — in the fresh
     * database both name coupons stand untouched, exactly as they will
     * stand at go-live. ---- */
    const TEST_DATA2 = path.join(DIR, 'test-data2.json');
    const BASE2 = 'http://127.0.0.1:18779';
    try { fs.unlinkSync(TEST_DATA2); } catch {}
    execFileSync('node', [path.join(DIR, 'seed.js')], {
      env: { ...process.env, DATA_FILE: TEST_DATA2 }, stdio: 'pipe',
    });
    const call2b = async (action, body, token) => {
      const rr = await fetch(`${BASE2}/api/${action}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Session': token || '' },
        body: JSON.stringify(body || {}),
      });
      return rr.json();
    };
    const server3 = spawn('node', [path.join(DIR, 'server.js')], {
      env: { ...process.env, PORT: '18779', DATA_FILE: TEST_DATA2, SETUP_TOKEN },
      stdio: 'pipe',
    });
    try {
      let up3 = false;
      for (let i = 0; i < 50 && !up3; i++) {
        try { const h = await (await fetch(`${BASE2}/health`)).json(); up3 = h.ok; } catch { await sleep(200); }
      }
      check('coupon-law phase: a fresh door boots', up3);

      // The Administrator claims this fresh door; Scarlet signs in as herself.
      let q = await call2b('createaccount', { name: 'Coupon Administrator', email: 'cadmin@example.invalid', password: 'cadminpass123', rightsAccepted: true, setupToken: SETUP_TOKEN });
      check('coupon-law phase: the Administrator claims the fresh door', q.ok && q.account.role === 'administrator');
      q = await call2b('signin', { identifier: 'Scarlet', password: key });
      const scarlet2 = q.token;
      q = await call2b('getsession', {}, scarlet2);
      check('coupon-law phase: Geneva and Brett both stand as pending gifts', q.ok && q.pendingRecipients.some((p) => p.name === 'Geneva') && q.pendingRecipients.some((p) => p.name === 'Brett'));

      // Geneva redeems her own name — typed messily, as a person types.
      q = await call2b('createaccount', { name: 'Geneva Guest', email: 'geneva-guest@example.invalid', password: 'genevaguest123', rightsAccepted: true });
      const genevaGuest = q.token;
      await call2b('signacknowledgment', { signatureName: 'Geneva Guest' }, genevaGuest);
      q = await call2b('redeemgiftcode', { code: '  geneva   jackson ' }, genevaGuest);
      check('the name coupon redeems: \u201cgeneva jackson\u201d, typed loosely, grants Player Lifetime', q.ok && q.grant === 'PLAYER_LIFETIME', q.ok ? q.message : q.error);
      q = await call2b('getsession', {}, genevaGuest);
      check('Player Lifetime by name includes the BOOK and the game (Joe\u2019s ruling)', q.ok && q.hasPlayer && q.hasBook && !!q.bookReaderUrl && !!q.gameUrl);
      check('the name coupon grants Player standing only — the account stays a member', q.ok && q.account.role === 'member' && q.entitlements.length === 1 && q.entitlements[0].grant === 'PLAYER_LIFETIME');

      // Brett redeems his name in lower case.
      q = await call2b('createaccount', { name: 'Brett Guest', email: 'brett-guest@example.invalid', password: 'brettguest123', rightsAccepted: true });
      const brettGuest = q.token;
      await call2b('signacknowledgment', { signatureName: 'Brett Guest' }, brettGuest);
      q = await call2b('redeemgiftcode', { code: 'brett bridge' }, brettGuest);
      check('the name coupon redeems: \u201cbrett bridge\u201d in lower case grants Player Lifetime', q.ok && q.grant === 'PLAYER_LIFETIME', q.ok ? q.message : q.error);
      q = await call2b('getsession', {}, brettGuest);
      check('Brett\u2019s lifetime, too, includes the book', q.ok && q.hasPlayer && q.hasBook && !!q.bookReaderUrl);

      // A name coupon works ONCE: a third member gets nothing from either name.
      q = await call2b('createaccount', { name: 'Late Guest', email: 'late-guest@example.invalid', password: 'lateguest123', rightsAccepted: true });
      const lateGuest = q.token;
      await call2b('signacknowledgment', { signatureName: 'Late Guest' }, lateGuest);
      q = await call2b('redeemgiftcode', { code: 'Geneva Jackson' }, lateGuest);
      check('a second redemption of Geneva\u2019s name is refused as already used', !q.ok && /already been used/i.test(q.error), q.error);
      q = await call2b('redeemgiftcode', { code: 'Brett Bridge' }, lateGuest);
      check('a second redemption of Brett\u2019s name is refused as already used', !q.ok && /already been used/i.test(q.error), q.error);
      q = await call2b('getsession', {}, lateGuest);
      check('the refused redemptions granted the late guest nothing', q.ok && !q.hasBook && !q.hasPlayer && q.bookReaderUrl === '' && q.gameUrl === '');

      // Wrong names — near-misses, crossed names, half-names — match nothing.
      q = await call2b('redeemgiftcode', { code: 'Geneva Bridges' }, lateGuest);
      check('a wrong name (\u201cGeneva Bridges\u201d) matches no gift', !q.ok && /match any gift/i.test(q.error), q.error);
      q = await call2b('redeemgiftcode', { code: 'Brett Jackson' }, lateGuest);
      check('a crossed name (\u201cBrett Jackson\u201d) matches no gift', !q.ok && /match any gift/i.test(q.error), q.error);
      q = await call2b('redeemgiftcode', { code: 'Geneva' }, lateGuest);
      check('a first name alone (\u201cGeneva\u201d) is not the coupon', !q.ok && /match any gift/i.test(q.error), q.error);

      // No gift code — minted or named — can carry Game Master or the suite.
      q = await call2b('creategiftcode', { personName: 'Coupon Guest', grant: 'GAME_MASTER' }, scarlet2);
      check('minting a Game Master gift code is refused outright', !q.ok && /never Game Master/i.test(q.error), q.error);
      const db2 = JSON.parse(fs.readFileSync(TEST_DATA2, 'utf8'));
      const nameRecs = db2.giftCodes.filter((c) => c.kind === 'name');
      check('the record shows exactly two name coupons, both redeemed, both Player Lifetime',
        nameRecs.length === 2 && nameRecs.every((c) => c.status === 'redeemed' && c.grant === 'PLAYER_LIFETIME'),
        nameRecs.map((c) => `${c.code}:${c.status}`).join(' \u00b7 '));
      check('no gift path wrote a Game Master entitlement or a new administrator',
        !db2.entitlements.some((e) => e.grant === 'GAME_MASTER') && !db2.giftCodes.some((c) => c.grant === 'GAME_MASTER')
        && db2.accounts.filter((a) => a.role !== 'member').length === 2,
        `entitlements: ${db2.entitlements.map((e) => e.grant).join(', ') || 'none'}`);
      check('both pending entries stand fulfilled by their name coupons',
        db2.pendingRecipients.every((p) => !!p.fulfilledCodeId));
    } finally { server3.kill(); }

    // Final counts in the throwaway database.
    const db = JSON.parse(fs.readFileSync(TEST_DATA, 'utf8'));
    console.log(`\nTest DB counts — accounts ${db.accounts.length} · acknowledgments ${db.acknowledgments.length} · gift_codes ${db.giftCodes.length} · entitlements ${db.entitlements.length} · sessions ${db.sessions.length} · ledger entries ${db.ledger.length} · pending ${db.pendingRecipients.filter((p) => !p.fulfilledCodeId).length} · passkeys ${(db.passkeys || []).length}`);
  } finally {
    server.kill();
  }

  const failed = results.filter((x) => !x.pass);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed.`);
  if (failed.length) { console.log('FAILED:', failed.map((f) => f.name).join(' · ')); process.exit(1); }
})().catch((e) => { console.error('BATTERY ERROR', e); process.exit(2); });
