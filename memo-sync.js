'use strict';
/**
 * HT GPS AI — driving-log memo sync (server side).
 *
 * Mounts on the existing Railway proxy (happy-trucker-proxy/server.js).
 * The handler is a plain Node http handler, so it works both as
 * `app.use('/v1/memo', handler)` in Express and standalone for tests.
 * IMPORTANT: mount it BEFORE `app.use(express.json())` — the proxy's
 * JSON parser has a 100kb default limit and would reject sync batches
 * and must never see raw attachment bodies. This handler parses its
 * own bodies with its own limits.
 *
 * Identity model (see API.md / README.md for the full rationale):
 *   - X-App-Secret (existing proxy gate) proves "the real app", NOT a
 *     user. It is baked into every APK, so it can never identify whose
 *     memos these are.
 *   - Per-user bearer token, issued by one of:
 *       a) Google Sign-In ID token (verified server-side) — survives
 *          data-clear, reinstall, and new phone. Primary path.
 *       b) Anonymous install id + recovery code — no account needed;
 *          the recovery code is what survives data-clear/reinstall.
 *     A device/install id alone is NOT enough: it dies with app data,
 *     which is exactly the failure this feature exists to fix.
 *   Tokens and recovery codes are stored only as SHA-256 hashes.
 *
 * Storage:
 *   - Memo metadata: SQLite file on a Railway Volume (node:sqlite,
 *     zero new dependencies) or in-memory (tests). schema.sql holds
 *     the Postgres equivalent for the scale-out path.
 *   - Attachments: S3-compatible object storage (Railway Buckets or
 *     Cloudflare R2) when configured, else a local directory
 *     (dev / Volume fallback).
 *
 * Env (all optional except where noted):
 *   APP_SECRET              same shared secret as the proxy (required)
 *   MEMO_DB_PATH            SQLite file path (default: in-memory —
 *                           set this in production or data is lost
 *                           on every restart)
 *   MEMO_ATTACH_DIR         local attachment dir (fallback store)
 *   MEMO_S3_ENDPOINT        e.g. https://<account>.r2.cloudflarestorage.com
 *                           or the Railway Buckets endpoint
 *   MEMO_S3_BUCKET, MEMO_S3_ACCESS_KEY, MEMO_S3_SECRET_KEY,
 *   MEMO_S3_REGION          (default 'auto', correct for R2)
 *   GOOGLE_CLIENT_ID        OAuth web client id; Google sign-in is
 *                           disabled (501) until this is set
 *   MEMO_QUOTA_BYTES        per-user attachment quota (default 500MB)
 *   MEMO_MAX_FILE_BYTES     per-attachment cap (default 50MB)
 *   MEMO_MAX_MEMOS          per-user memo count cap (default 20000)
 *   MEMO_BACKUP_DIR         if set with MEMO_DB_PATH, a daily SQLite
 *                           backup copy is written here (point it at
 *                           the Volume; copy off-box is a deploy step)
 */

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { pipeline } = require('stream/promises');

const KINDS = new Set(['TEXT', 'VOICE', 'PHOTO', 'VIDEO', 'FILE']);
const DEFAULTS = {
  quotaBytes: 500 * 1024 * 1024,
  maxFileBytes: 50 * 1024 * 1024,
  maxMemos: 20000,
  maxTextChars: 100000,
  maxSyncBatch: 500,
  maxJsonBytes: 2 * 1024 * 1024,
};

const sha256hex = (s) => crypto.createHash('sha256').update(s).digest('hex');
const newId = () => crypto.randomUUID();
const newToken = () => crypto.randomBytes(32).toString('base64url');

// Recovery code: 20 chars from a 32-symbol alphabet (100 bits),
// grouped XXXX-XXXX-XXXX-XXXX-XXXX. No 0/O/1/I/L confusion.
const RC_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
function newRecoveryCode() {
  const bytes = crypto.randomBytes(20);
  let raw = '';
  for (const b of bytes) raw += RC_ALPHABET[b % RC_ALPHABET.length];
  return raw.match(/.{4}/g).join('-');
}
const normalizeRecoveryCode = (s) =>
  String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');

/* ------------------------------------------------------------------ */
/* Metadata stores                                                     */
/* ------------------------------------------------------------------ */

/**
 * Store interface (all synchronous; SQLite and in-memory both are):
 *   createUser({googleSub, installIdHash, recoveryHash}) -> user
 *   getUserById / ByGoogleSub / ByInstallHash / ByRecoveryHash
 *   setRecoveryHash(userId, hash), setGoogleSub(userId, sub)
 *   createToken(userId, tokenHash), userIdByTokenHash(hash),
 *   deleteToken(hash)
 *   nextSeq(userId) -> int   (per-user monotonic sync cursor)
 *   getMemo(userId, id), putMemo(userId, memo), countMemos(userId)
 *   listChanges(userId, sinceSeq, limit) -> memos with seq > sinceSeq
 *   addAttachment(meta), getAttachment(userId, id),
 *   deleteAttachment(userId, id), attachmentUsage(userId)
 *   mergeUsers(fromId, toId), deleteUser(userId)
 *   backupTo(filePath) (optional), close()
 * Memo row: {id, date, kind, text, attachmentId, createdAtMs,
 *            updatedAtMs, deleted, seq}
 */

class MemoryMetaStore {
  constructor() {
    this.users = new Map();       // id -> user
    this.tokens = new Map();      // tokenHash -> userId
    this.memos = new Map();       // userId -> Map(id -> memo)
    this.attachments = new Map(); // userId -> Map(id -> meta)
  }
  createUser({ googleSub = null, installIdHash = null, recoveryHash = null }) {
    const user = { id: newId(), googleSub, installIdHash, recoveryHash, syncSeq: 0, createdAtMs: Date.now() };
    this.users.set(user.id, user);
    this.memos.set(user.id, new Map());
    this.attachments.set(user.id, new Map());
    return user;
  }
  getUserById(id) { return this.users.get(id) || null; }
  _find(field, value) {
    if (!value) return null;
    for (const u of this.users.values()) if (u[field] === value) return u;
    return null;
  }
  getUserByGoogleSub(s) { return this._find('googleSub', s); }
  getUserByInstallHash(h) { return this._find('installIdHash', h); }
  getUserByRecoveryHash(h) { return this._find('recoveryHash', h); }
  setRecoveryHash(userId, hash) { this.users.get(userId).recoveryHash = hash; }
  setGoogleSub(userId, sub) { this.users.get(userId).googleSub = sub; }
  createToken(userId, tokenHash) { this.tokens.set(tokenHash, userId); }
  userIdByTokenHash(hash) { return this.tokens.get(hash) || null; }
  deleteToken(hash) { this.tokens.delete(hash); }
  nextSeq(userId) { return ++this.users.get(userId).syncSeq; }
  currentSeq(userId) { return this.users.get(userId).syncSeq; }
  getMemo(userId, id) { return this.memos.get(userId)?.get(id) || null; }
  putMemo(userId, memo) { this.memos.get(userId).set(memo.id, { ...memo }); }
  countMemos(userId) {
    let n = 0;
    for (const m of this.memos.get(userId).values()) if (!m.deleted) n++;
    return n;
  }
  listChanges(userId, sinceSeq, limit) {
    return [...this.memos.get(userId).values()]
      .filter((m) => m.seq > sinceSeq)
      .sort((a, b) => a.seq - b.seq)
      .slice(0, limit)
      .map((m) => ({ ...m }));
  }
  addAttachment(meta) { this.attachments.get(meta.userId).set(meta.id, { ...meta }); }
  getAttachment(userId, id) { return this.attachments.get(userId)?.get(id) || null; }
  deleteAttachment(userId, id) { this.attachments.get(userId)?.delete(id); }
  attachmentUsage(userId) {
    let bytes = 0, count = 0;
    for (const a of this.attachments.get(userId).values()) { bytes += a.size; count++; }
    return { bytes, count };
  }
  listAttachmentKeys(userId) {
    return [...(this.attachments.get(userId)?.values() || [])].map((a) => a.storageKey);
  }
  mergeUsers(fromId, toId) {
    for (const memo of this.memos.get(fromId).values()) {
      const existing = this.memos.get(toId).get(memo.id);
      if (!existing || memo.updatedAtMs > existing.updatedAtMs) {
        this.memos.get(toId).set(memo.id, { ...memo, seq: this.nextSeq(toId) });
      }
    }
    for (const att of this.attachments.get(fromId).values()) {
      this.attachments.get(toId).set(att.id, { ...att, userId: toId });
    }
    for (const [hash, uid] of this.tokens) if (uid === fromId) this.tokens.delete(hash);
    this.users.delete(fromId);
    this.memos.delete(fromId);
    this.attachments.delete(fromId);
  }
  deleteUser(userId) {
    for (const [hash, uid] of this.tokens) if (uid === userId) this.tokens.delete(hash);
    this.users.delete(userId);
    this.memos.delete(userId);
    this.attachments.delete(userId);
  }
  close() {}
}

class SqliteMetaStore {
  constructor(dbPath) {
    const { DatabaseSync } = require('node:sqlite');
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        google_sub TEXT UNIQUE,
        install_id_hash TEXT UNIQUE,
        recovery_hash TEXT UNIQUE,
        sync_seq INTEGER NOT NULL DEFAULT 0,
        created_at_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS tokens (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS memos (
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        id TEXT NOT NULL,
        date TEXT NOT NULL,
        kind TEXT NOT NULL,
        text TEXT NOT NULL DEFAULT '',
        attachment_id TEXT,
        created_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        deleted INTEGER NOT NULL DEFAULT 0,
        seq INTEGER NOT NULL,
        PRIMARY KEY (user_id, id)
      );
      CREATE INDEX IF NOT EXISTS memos_seq ON memos(user_id, seq);
      CREATE TABLE IF NOT EXISTS attachments (
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        id TEXT NOT NULL,
        storage_key TEXT NOT NULL,
        file_name TEXT,
        content_type TEXT,
        size INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        PRIMARY KEY (user_id, id)
      );
    `);
  }
  _user(row) {
    if (!row) return null;
    return {
      id: row.id, googleSub: row.google_sub, installIdHash: row.install_id_hash,
      recoveryHash: row.recovery_hash, syncSeq: row.sync_seq, createdAtMs: row.created_at_ms,
    };
  }
  createUser({ googleSub = null, installIdHash = null, recoveryHash = null }) {
    const user = { id: newId(), googleSub, installIdHash, recoveryHash, syncSeq: 0, createdAtMs: Date.now() };
    this.db.prepare(
      'INSERT INTO users (id, google_sub, install_id_hash, recovery_hash, sync_seq, created_at_ms) VALUES (?,?,?,?,0,?)'
    ).run(user.id, googleSub, installIdHash, recoveryHash, user.createdAtMs);
    return user;
  }
  getUserById(id) { return this._user(this.db.prepare('SELECT * FROM users WHERE id=?').get(id)); }
  getUserByGoogleSub(s) { return s ? this._user(this.db.prepare('SELECT * FROM users WHERE google_sub=?').get(s)) : null; }
  getUserByInstallHash(h) { return h ? this._user(this.db.prepare('SELECT * FROM users WHERE install_id_hash=?').get(h)) : null; }
  getUserByRecoveryHash(h) { return h ? this._user(this.db.prepare('SELECT * FROM users WHERE recovery_hash=?').get(h)) : null; }
  setRecoveryHash(userId, hash) { this.db.prepare('UPDATE users SET recovery_hash=? WHERE id=?').run(hash, userId); }
  setGoogleSub(userId, sub) { this.db.prepare('UPDATE users SET google_sub=? WHERE id=?').run(sub, userId); }
  createToken(userId, tokenHash) {
    this.db.prepare('INSERT INTO tokens (token_hash, user_id, created_at_ms) VALUES (?,?,?)')
      .run(tokenHash, userId, Date.now());
  }
  userIdByTokenHash(hash) {
    const row = this.db.prepare('SELECT user_id FROM tokens WHERE token_hash=?').get(hash);
    return row ? row.user_id : null;
  }
  deleteToken(hash) { this.db.prepare('DELETE FROM tokens WHERE token_hash=?').run(hash); }
  nextSeq(userId) {
    const row = this.db.prepare(
      'UPDATE users SET sync_seq = sync_seq + 1 WHERE id=? RETURNING sync_seq'
    ).get(userId);
    return row.sync_seq;
  }
  currentSeq(userId) {
    return this.db.prepare('SELECT sync_seq FROM users WHERE id=?').get(userId).sync_seq;
  }
  _memo(row) {
    if (!row) return null;
    return {
      id: row.id, date: row.date, kind: row.kind, text: row.text,
      attachmentId: row.attachment_id, createdAtMs: row.created_at_ms,
      updatedAtMs: row.updated_at_ms, deleted: !!row.deleted, seq: row.seq,
    };
  }
  getMemo(userId, id) {
    return this._memo(this.db.prepare('SELECT * FROM memos WHERE user_id=? AND id=?').get(userId, id));
  }
  putMemo(userId, m) {
    this.db.prepare(`
      INSERT INTO memos (user_id,id,date,kind,text,attachment_id,created_at_ms,updated_at_ms,deleted,seq)
      VALUES (?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(user_id,id) DO UPDATE SET
        date=excluded.date, kind=excluded.kind, text=excluded.text,
        attachment_id=excluded.attachment_id, created_at_ms=excluded.created_at_ms,
        updated_at_ms=excluded.updated_at_ms, deleted=excluded.deleted, seq=excluded.seq
    `).run(userId, m.id, m.date, m.kind, m.text, m.attachmentId,
      m.createdAtMs, m.updatedAtMs, m.deleted ? 1 : 0, m.seq);
  }
  countMemos(userId) {
    return this.db.prepare('SELECT COUNT(*) AS n FROM memos WHERE user_id=? AND deleted=0').get(userId).n;
  }
  listChanges(userId, sinceSeq, limit) {
    return this.db.prepare(
      'SELECT * FROM memos WHERE user_id=? AND seq>? ORDER BY seq ASC LIMIT ?'
    ).all(userId, sinceSeq, limit).map((r) => this._memo(r));
  }
  addAttachment(a) {
    this.db.prepare(
      'INSERT INTO attachments (user_id,id,storage_key,file_name,content_type,size,sha256,created_at_ms) VALUES (?,?,?,?,?,?,?,?)'
    ).run(a.userId, a.id, a.storageKey, a.fileName, a.contentType, a.size, a.sha256, a.createdAtMs);
  }
  getAttachment(userId, id) {
    const row = this.db.prepare('SELECT * FROM attachments WHERE user_id=? AND id=?').get(userId, id);
    if (!row) return null;
    return {
      id: row.id, userId: row.user_id, storageKey: row.storage_key,
      fileName: row.file_name, contentType: row.content_type,
      size: row.size, sha256: row.sha256, createdAtMs: row.created_at_ms,
    };
  }
  deleteAttachment(userId, id) {
    this.db.prepare('DELETE FROM attachments WHERE user_id=? AND id=?').run(userId, id);
  }
  attachmentUsage(userId) {
    const row = this.db.prepare(
      'SELECT COALESCE(SUM(size),0) AS bytes, COUNT(*) AS count FROM attachments WHERE user_id=?'
    ).get(userId);
    return { bytes: row.bytes, count: row.count };
  }
  listAttachmentKeys(userId) {
    return this.db.prepare('SELECT storage_key FROM attachments WHERE user_id=?')
      .all(userId).map((r) => r.storage_key);
  }
  mergeUsers(fromId, toId) {
    const fromMemos = this.db.prepare('SELECT * FROM memos WHERE user_id=?').all(fromId)
      .map((r) => this._memo(r));
    for (const memo of fromMemos) {
      const existing = this.getMemo(toId, memo.id);
      if (!existing || memo.updatedAtMs > existing.updatedAtMs) {
        this.putMemo(toId, { ...memo, seq: this.nextSeq(toId) });
      }
    }
    this.db.prepare('UPDATE attachments SET user_id=? WHERE user_id=?').run(toId, fromId);
    this.db.prepare('DELETE FROM users WHERE id=?').run(fromId); // cascades tokens/memos
  }
  deleteUser(userId) { this.db.prepare('DELETE FROM users WHERE id=?').run(userId); }
  backupTo(filePath) {
    this.db.prepare('VACUUM INTO ?').run(filePath);
  }
  close() { this.db.close(); }
}

/* ------------------------------------------------------------------ */
/* Attachment stores                                                   */
/* ------------------------------------------------------------------ */

class FsAttachmentStore {
  constructor(dir) {
    this.dir = dir;
    fs.mkdirSync(dir, { recursive: true });
  }
  _path(key) {
    // Keys are server-generated (userId/attachmentId); still, refuse
    // anything that would escape the base dir.
    const p = path.resolve(this.dir, key);
    if (!p.startsWith(path.resolve(this.dir) + path.sep)) throw new Error('bad key');
    return p;
  }
  async putFile(key, tmpPath) {
    const dest = this._path(key);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    await fs.promises.copyFile(tmpPath, dest);
  }
  async getStream(key) {
    const p = this._path(key);
    if (!fs.existsSync(p)) return null;
    return fs.createReadStream(p);
  }
  async delete(key) {
    await fs.promises.rm(this._path(key), { force: true });
  }
  presignGet() { return null; } // served through the proxy instead
}

/* AWS Signature Version 4 (S3-compatible: Railway Buckets, R2, S3). */
function sigV4Sign({ method, url, headers, payloadHash, accessKey, secretKey, region, service, date }) {
  const amzDate = date.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const allHeaders = { ...headers, host: url.host, 'x-amz-date': amzDate };
  const signedHeaderNames = Object.keys(allHeaders).map((h) => h.toLowerCase()).sort();
  const canonicalHeaders = signedHeaderNames
    .map((h) => `${h}:${String(allHeaders[h]).trim()}\n`).join('');
  const canonicalRequest = [
    method,
    url.pathname.split('/').map(encodeURIComponent).join('/').replace(/%2F/g, '/'),
    [...url.searchParams.entries()].sort()
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&'),
    canonicalHeaders,
    signedHeaderNames.join(';'),
    payloadHash,
  ].join('\n');
  const scope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256hex(canonicalRequest)].join('\n');
  const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest();
  let k = hmac('AWS4' + secretKey, dateStamp);
  k = hmac(k, region); k = hmac(k, service); k = hmac(k, 'aws4_request');
  const signature = crypto.createHmac('sha256', k).update(stringToSign).digest('hex');
  return {
    amzDate, canonicalRequest, signature,
    authorization: `AWS4-HMAC-SHA256 Credential=${accessKey}/${scope}, ` +
      `SignedHeaders=${signedHeaderNames.join(';')}, Signature=${signature}`,
  };
}

class S3AttachmentStore {
  constructor({ endpoint, bucket, accessKey, secretKey, region = 'auto' }) {
    this.endpoint = endpoint.replace(/\/$/, '');
    this.bucket = bucket;
    this.accessKey = accessKey;
    this.secretKey = secretKey;
    this.region = region;
  }
  _url(key) {
    return new URL(`${this.endpoint}/${this.bucket}/${key.split('/').map(encodeURIComponent).join('/')}`);
  }
  _signedHeaders(method, url, payloadHash, extra = {}) {
    const headers = { 'x-amz-content-sha256': payloadHash, ...extra };
    const { authorization, amzDate } = sigV4Sign({
      method, url, headers, payloadHash,
      accessKey: this.accessKey, secretKey: this.secretKey,
      region: this.region, service: 's3', date: new Date(),
    });
    return { ...headers, Authorization: authorization, 'x-amz-date': amzDate };
  }
  async putFile(key, tmpPath, size, sha256) {
    const url = this._url(key);
    const headers = this._signedHeaders('PUT', url, sha256, { 'content-length': String(size) });
    const res = await fetch(url, {
      method: 'PUT', headers, body: fs.createReadStream(tmpPath), duplex: 'half',
    });
    if (!res.ok) throw new Error(`object store PUT failed: ${res.status}`);
  }
  async getStream() { return null; } // downloads go via presigned URL
  presignGet(key, ttlSeconds = 600) {
    const url = this._url(key);
    const date = new Date();
    const amzDate = date.toISOString().replace(/[:-]|\.\d{3}/g, '');
    const scope = `${amzDate.slice(0, 8)}/${this.region}/s3/aws4_request`;
    url.searchParams.set('X-Amz-Algorithm', 'AWS4-HMAC-SHA256');
    url.searchParams.set('X-Amz-Credential', `${this.accessKey}/${scope}`);
    url.searchParams.set('X-Amz-Date', amzDate);
    url.searchParams.set('X-Amz-Expires', String(ttlSeconds));
    url.searchParams.set('X-Amz-SignedHeaders', 'host');
    const { signature } = sigV4Sign({
      method: 'GET', url, headers: {}, payloadHash: 'UNSIGNED-PAYLOAD',
      accessKey: this.accessKey, secretKey: this.secretKey,
      region: this.region, service: 's3', date,
    });
    url.searchParams.set('X-Amz-Signature', signature);
    return url.toString();
  }
  async delete(key) {
    const url = this._url(key);
    const headers = this._signedHeaders('DELETE', url, sha256hex(''));
    const res = await fetch(url, { method: 'DELETE', headers });
    if (!res.ok && res.status !== 404) throw new Error(`object store DELETE failed: ${res.status}`);
  }
}

/* ------------------------------------------------------------------ */
/* HTTP handler                                                        */
/* ------------------------------------------------------------------ */

function createMemoHandler(options = {}) {
  const appSecret = options.appSecret ?? process.env.APP_SECRET ?? '';
  if (!appSecret) throw new Error('memo-sync: APP_SECRET is required');
  const limits = { ...DEFAULTS, ...(options.limits || {}) };
  const meta = options.metaStore || (process.env.MEMO_DB_PATH
    ? new SqliteMetaStore(process.env.MEMO_DB_PATH)
    : new MemoryMetaStore());
  const attachments = options.attachmentStore || (
    process.env.MEMO_S3_ENDPOINT && process.env.MEMO_S3_BUCKET
      ? new S3AttachmentStore({
          endpoint: process.env.MEMO_S3_ENDPOINT,
          bucket: process.env.MEMO_S3_BUCKET,
          accessKey: process.env.MEMO_S3_ACCESS_KEY,
          secretKey: process.env.MEMO_S3_SECRET_KEY,
          region: process.env.MEMO_S3_REGION || 'auto',
        })
      : new FsAttachmentStore(process.env.MEMO_ATTACH_DIR ||
          path.join(os.tmpdir(), 'ht-memo-attachments')));
  const googleClientId = options.googleClientId ?? process.env.GOOGLE_CLIENT_ID ?? '';
  const verifyGoogleIdToken = options.verifyGoogleIdToken || (async (idToken) => {
    const res = await fetch(
      `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`);
    if (!res.ok) return null;
    const data = await res.json();
    if (data.aud !== googleClientId || !data.sub) return null;
    return { sub: data.sub, email: data.email || null };
  });

  // Auth-endpoint rate limit: recovery-code / token guessing brake.
  const authBuckets = new Map();
  function authRateOk(ip) {
    const now = Date.now();
    let b = authBuckets.get(ip);
    if (!b || now - b.start > 3600_000) { b = { start: now, count: 0 }; authBuckets.set(ip, b); }
    return ++b.count <= 30;
  }

  function sendJson(res, status, obj) {
    const body = JSON.stringify(obj);
    res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
    res.end(body);
  }
  const err = (res, status, code, message, extra = {}) =>
    sendJson(res, status, { error: { code, message, ...extra } });

  function readJson(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      req.on('data', (c) => {
        size += c.length;
        if (size > limits.maxJsonBytes) { reject(Object.assign(new Error('too large'), { status: 413 })); req.destroy(); }
        else chunks.push(c);
      });
      req.on('end', () => {
        if (size === 0) return resolve({});
        try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
        catch { reject(Object.assign(new Error('invalid JSON'), { status: 400 })); }
      });
      req.on('error', reject);
    });
  }

  function issueToken(userId) {
    const token = newToken();
    meta.createToken(userId, sha256hex(token));
    return token;
  }

  function authedUserId(req) {
    const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
    if (!m) return null;
    return meta.userIdByTokenHash(sha256hex(m[1]));
  }

  function validateMemo(m) {
    if (!m || typeof m.id !== 'string' || !m.id || m.id.length > 64) return 'id required';
    if (!/^\d{4}-\d{2}-\d{2}$/.test(m.date || '')) return 'date must be yyyy-MM-dd';
    if (!KINDS.has(m.kind)) return 'kind must be TEXT|VOICE|PHOTO|VIDEO|FILE';
    if (typeof (m.text ?? '') !== 'string' || (m.text ?? '').length > limits.maxTextChars) {
      return `text too long (max ${limits.maxTextChars} chars)`;
    }
    if (!Number.isFinite(m.createdAtMs) || !Number.isFinite(m.updatedAtMs)) {
      return 'createdAtMs/updatedAtMs required';
    }
    return null;
  }

  // Last-write-wins by client updatedAtMs. Returns 'applied'|'stale'|'quota'.
  function applyUpsert(userId, m) {
    const existing = meta.getMemo(userId, m.id);
    if (existing && existing.updatedAtMs >= m.updatedAtMs) return 'stale';
    if (!existing && meta.countMemos(userId) >= limits.maxMemos) return 'quota';
    meta.putMemo(userId, {
      id: m.id, date: m.date, kind: m.kind, text: m.text ?? '',
      attachmentId: m.attachmentId ?? null,
      createdAtMs: m.createdAtMs, updatedAtMs: m.updatedAtMs,
      deleted: false, seq: meta.nextSeq(userId),
    });
    return 'applied';
  }

  function applyDelete(userId, id, updatedAtMs) {
    const existing = meta.getMemo(userId, id);
    if (existing && existing.updatedAtMs >= updatedAtMs) return 'stale';
    meta.putMemo(userId, {
      id, date: existing?.date || '1970-01-01', kind: existing?.kind || 'TEXT',
      text: '', attachmentId: null,
      createdAtMs: existing?.createdAtMs || updatedAtMs, updatedAtMs,
      deleted: true, seq: meta.nextSeq(userId),
    });
    return 'applied';
  }

  const publicMemo = (m) => ({
    id: m.id, date: m.date, kind: m.kind, text: m.text,
    attachmentId: m.attachmentId, createdAtMs: m.createdAtMs,
    updatedAtMs: m.updatedAtMs, deleted: m.deleted, seq: m.seq,
  });

  async function handle(req, res) {
    try {
      // App gate: same shared secret as every other proxy endpoint.
      if (req.headers['x-app-secret'] !== appSecret) {
        return err(res, 401, 'unauthorized', 'Unauthorized');
      }
      const url = new URL(req.url, 'http://internal');
      const route = url.pathname.replace(/^\/v1\/memo/, '') || '/';
      const method = req.method;
      const ip = req.socket?.remoteAddress || 'unknown';

      /* ---- auth issuance (app secret only) ---- */
      if (method === 'POST' && route.startsWith('/auth/') && route !== '/auth/recovery-code') {
        if (!authRateOk(ip)) return err(res, 429, 'rate_limited', 'Too many attempts. Try again later.');
        const body = await readJson(req);

        if (route === '/auth/anonymous') {
          const installId = String(body.installId || '');
          if (installId.length < 16) return err(res, 400, 'bad_request', 'installId required (client-generated UUID)');
          const installIdHash = sha256hex(installId);
          let user = meta.getUserByInstallHash(installIdHash);
          let recoveryCode = null;
          if (!user) {
            recoveryCode = newRecoveryCode();
            user = meta.createUser({
              installIdHash,
              recoveryHash: sha256hex(normalizeRecoveryCode(recoveryCode)),
            });
          }
          // recoveryCode is returned only on first creation; the app
          // must show it to the driver once ("write this down").
          return sendJson(res, 200, { userId: user.id, token: issueToken(user.id), recoveryCode });
        }

        if (route === '/auth/recover') {
          const code = normalizeRecoveryCode(body.recoveryCode);
          const user = code && meta.getUserByRecoveryHash(sha256hex(code));
          if (!user) return err(res, 404, 'not_found', 'Recovery code not recognized');
          return sendJson(res, 200, { userId: user.id, token: issueToken(user.id) });
        }

        if (route === '/auth/google') {
          if (!googleClientId && !options.verifyGoogleIdToken) {
            return err(res, 501, 'not_configured', 'Google sign-in is not configured on the server');
          }
          const identity = body.idToken && await verifyGoogleIdToken(body.idToken);
          if (!identity) return err(res, 401, 'unauthorized', 'Invalid Google ID token');
          let user = meta.getUserByGoogleSub(identity.sub);
          const anonUserId = authedUserId(req); // optional: merge anon data in
          if (!user && anonUserId) {
            // First Google sign-in from an anonymous account: keep the
            // same user row (and all its memos), just link Google.
            meta.setGoogleSub(anonUserId, identity.sub);
            user = meta.getUserById(anonUserId);
          } else if (user && anonUserId && anonUserId !== user.id) {
            meta.mergeUsers(anonUserId, user.id);
          } else if (!user) {
            user = meta.createUser({ googleSub: identity.sub });
          }
          return sendJson(res, 200, { userId: user.id, token: issueToken(user.id) });
        }
        return err(res, 404, 'not_found', 'Unknown auth route');
      }

      /* ---- everything below needs a user token ---- */
      const userId = authedUserId(req);
      if (!userId) return err(res, 401, 'unauthorized', 'User token required');

      if (method === 'POST' && route === '/auth/recovery-code') {
        const recoveryCode = newRecoveryCode();
        meta.setRecoveryHash(userId, sha256hex(normalizeRecoveryCode(recoveryCode)));
        return sendJson(res, 200, { recoveryCode });
      }
      if (method === 'DELETE' && route === '/auth/token') {
        meta.deleteToken(sha256hex(/^Bearer (.+)$/.exec(req.headers.authorization)[1]));
        return sendJson(res, 200, { ok: true });
      }
      if (method === 'DELETE' && route === '/account') {
        for (const key of meta.listAttachmentKeys(userId)) {
          try { await attachments.delete(key); } catch { /* best effort */ }
        }
        meta.deleteUser(userId);
        return sendJson(res, 200, { ok: true });
      }

      if (method === 'GET' && route === '/usage') {
        const usage = meta.attachmentUsage(userId);
        return sendJson(res, 200, {
          memoCount: meta.countMemos(userId), maxMemos: limits.maxMemos,
          attachmentCount: usage.count, attachmentBytes: usage.bytes,
          quotaBytes: limits.quotaBytes, maxFileBytes: limits.maxFileBytes,
        });
      }

      /* ---- memo sync ---- */
      if (method === 'POST' && route === '/sync') {
        const body = await readJson(req);
        const upserts = Array.isArray(body.upserts) ? body.upserts : [];
        const deletes = Array.isArray(body.deletes) ? body.deletes : [];
        if (upserts.length + deletes.length > limits.maxSyncBatch) {
          return err(res, 413, 'batch_too_large', `Max ${limits.maxSyncBatch} changes per sync`);
        }
        const rejected = [];
        for (const m of upserts) {
          const problem = validateMemo(m);
          if (problem) { rejected.push({ id: m?.id || null, reason: problem }); continue; }
          if (applyUpsert(userId, m) === 'quota') {
            rejected.push({ id: m.id, reason: 'memo count quota exceeded' });
          }
        }
        for (const d of deletes) {
          if (d && typeof d.id === 'string' && Number.isFinite(d.updatedAtMs)) {
            applyDelete(userId, d.id, d.updatedAtMs);
          }
        }
        const sinceSeq = Number(body.sinceSeq) || 0;
        const changes = meta.listChanges(userId, sinceSeq, 1000).map(publicMemo);
        return sendJson(res, 200, {
          serverSeq: meta.currentSeq(userId), changes, rejected,
          hasMore: changes.length === 1000,
        });
      }

      if (method === 'GET' && route === '/memos') {
        const sinceSeq = Number(url.searchParams.get('sinceSeq')) || 0;
        const changes = meta.listChanges(userId, sinceSeq, 1000).map(publicMemo);
        return sendJson(res, 200, {
          serverSeq: meta.currentSeq(userId), changes,
          hasMore: changes.length === 1000,
        });
      }

      const memoMatch = /^\/memos\/([^/]+)$/.exec(route);
      if (memoMatch && method === 'PUT') {
        const body = await readJson(req);
        const m = { ...body, id: decodeURIComponent(memoMatch[1]) };
        const problem = validateMemo(m);
        if (problem) return err(res, 400, 'bad_request', problem);
        const result = applyUpsert(userId, m);
        if (result === 'quota') {
          return err(res, 413, 'quota_exceeded', 'Memo count quota exceeded',
            { maxMemos: limits.maxMemos });
        }
        return sendJson(res, 200, { ok: true, applied: result === 'applied' });
      }
      if (memoMatch && method === 'DELETE') {
        const body = await readJson(req).catch(() => ({}));
        const updatedAtMs = Number(body.updatedAtMs) || Date.now();
        applyDelete(userId, decodeURIComponent(memoMatch[1]), updatedAtMs);
        return sendJson(res, 200, { ok: true });
      }

      /* ---- attachments ---- */
      if (method === 'POST' && route === '/attachments') {
        const usage = meta.attachmentUsage(userId);
        const declared = Number(req.headers['content-length']) || 0;
        if (declared > limits.maxFileBytes) {
          return err(res, 413, 'file_too_large', 'Attachment exceeds per-file limit',
            { maxFileBytes: limits.maxFileBytes });
        }
        if (usage.bytes + declared > limits.quotaBytes) {
          return err(res, 413, 'quota_exceeded', 'Attachment storage quota exceeded',
            { quotaBytes: limits.quotaBytes, usedBytes: usage.bytes });
        }
        // Spool to a temp file, enforcing the cap while streaming and
        // hashing as we go (content-length can lie or be absent).
        const tmpPath = path.join(os.tmpdir(), `ht-memo-up-${newId()}`);
        const hash = crypto.createHash('sha256');
        let size = 0;
        let overflow = false;
        try {
          await pipeline(req, async function* (source) {
            for await (const chunk of source) {
              size += chunk.length;
              if (size > limits.maxFileBytes || usage.bytes + size > limits.quotaBytes) {
                overflow = true;
                throw new Error('overflow');
              }
              hash.update(chunk);
              yield chunk;
            }
          }, fs.createWriteStream(tmpPath));
        } catch (e) {
          await fs.promises.rm(tmpPath, { force: true });
          if (overflow) {
            return err(res, 413, 'quota_exceeded', 'Attachment exceeds size limit or quota',
              { quotaBytes: limits.quotaBytes, usedBytes: usage.bytes, maxFileBytes: limits.maxFileBytes });
          }
          throw e;
        }
        const attachmentId = newId();
        const storageKey = `${userId}/${attachmentId}`;
        const sha256 = hash.digest('hex');
        try {
          await attachments.putFile(storageKey, tmpPath, size, sha256);
        } finally {
          await fs.promises.rm(tmpPath, { force: true });
        }
        meta.addAttachment({
          id: attachmentId, userId, storageKey,
          fileName: String(req.headers['x-file-name'] || '').slice(0, 255) || null,
          contentType: String(req.headers['content-type'] || 'application/octet-stream'),
          size, sha256, createdAtMs: Date.now(),
        });
        return sendJson(res, 201, {
          attachmentId, size, sha256,
          usedBytes: usage.bytes + size, quotaBytes: limits.quotaBytes,
        });
      }

      const attMatch = /^\/attachments\/([^/]+)$/.exec(route);
      if (attMatch && method === 'GET') {
        const att = meta.getAttachment(userId, decodeURIComponent(attMatch[1]));
        if (!att) return err(res, 404, 'not_found', 'Attachment not found');
        const presigned = attachments.presignGet(att.storageKey);
        if (presigned) {
          res.writeHead(302, { Location: presigned });
          return res.end();
        }
        const stream = await attachments.getStream(att.storageKey);
        if (!stream) return err(res, 404, 'not_found', 'Attachment data missing');
        res.writeHead(200, {
          'Content-Type': att.contentType || 'application/octet-stream',
          'Content-Length': att.size,
          'X-Content-Sha256': att.sha256,
        });
        return pipeline(stream, res).catch(() => res.destroy());
      }
      if (attMatch && method === 'DELETE') {
        const att = meta.getAttachment(userId, decodeURIComponent(attMatch[1]));
        if (att) {
          meta.deleteAttachment(userId, att.id);
          try { await attachments.delete(att.storageKey); } catch { /* orphan cleanup is a deploy-time job */ }
        }
        return sendJson(res, 200, { ok: true });
      }

      return err(res, 404, 'not_found', 'Unknown route');
    } catch (e) {
      if (!res.headersSent) {
        err(res, e.status || 500, 'internal', e.status ? e.message : 'Internal error');
      } else {
        res.destroy();
      }
      if (!e.status) console.error('memo-sync error:', e);
    }
  }

  handle.metaStore = meta;
  handle.attachmentStore = attachments;
  return handle;
}

/**
 * Daily SQLite backup copy (only when MEMO_DB_PATH + MEMO_BACKUP_DIR
 * are set). Keeps the newest 7. Copying off the Volume (e.g. to the
 * object bucket) is a deploy step — see README.md.
 */
function startDailyBackup(metaStore, backupDir) {
  if (!metaStore.backupTo || !backupDir) return null;
  fs.mkdirSync(backupDir, { recursive: true });
  const run = () => {
    try {
      const stamp = new Date().toISOString().slice(0, 10);
      metaStore.backupTo(path.join(backupDir, `memo-${stamp}.sqlite`));
      const files = fs.readdirSync(backupDir)
        .filter((f) => f.startsWith('memo-') && f.endsWith('.sqlite')).sort();
      for (const f of files.slice(0, -7)) fs.rmSync(path.join(backupDir, f), { force: true });
    } catch (e) {
      console.error('memo backup failed:', e.message);
    }
  };
  run();
  const timer = setInterval(run, 24 * 3600_000);
  timer.unref();
  return timer;
}

module.exports = {
  createMemoHandler, MemoryMetaStore, SqliteMetaStore,
  FsAttachmentStore, S3AttachmentStore, sigV4Sign, startDailyBackup,
};
