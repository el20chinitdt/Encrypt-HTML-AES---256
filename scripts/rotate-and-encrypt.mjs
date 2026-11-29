import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

const { subtle } = globalThis.crypto;
const enc = new TextEncoder();
const dec = new TextDecoder();

const { VAULT_ARCHIVE_SECRET } = process.env;
if (!VAULT_ARCHIVE_SECRET) {
  throw new Error('Falta el Secret VAULT_ARCHIVE_SECRET en GitHub Actions.');
}

const toUrlSafe = (b64) => b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64 = (buf) => toUrlSafe(Buffer.from(buf).toString('base64'));
const unb64 = (str) => new Uint8Array(Buffer.from(str.replace(/-/g, '+').replace(/_/g, '/'), 'base64'));
const rb = (n) => new Uint8Array(crypto.randomBytes(n));

const cleanSlug = (s) => String(s || '').trim().replace(/\s+/g, '-').replace(/[^a-zA-Z0-9._-]/g, '') || 'player-01';
const normHost = (d) =>
  String(d || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0]
    .split(':')[0]
    .replace(/^www\./, '');

function chacha20(key32, nonce12, data) {
  const s = new Uint32Array(16);
  s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) {
    const o = i * 4;
    s[4 + i] = key32[o] | (key32[o + 1] << 8) | (key32[o + 2] << 16) | (key32[o + 3] << 24);
  }
  s[12] = 1;
  for (let i = 0; i < 3; i++) {
    const o = i * 4;
    s[13 + i] = nonce12[o] | (nonce12[o + 1] << 8) | (nonce12[o + 2] << 16) | (nonce12[o + 3] << 24);
  }
  const out = new Uint8Array(data.length);
  const x = new Uint32Array(16);
  const blk = new Uint8Array(64);
  const qr = (a, b, c, d) => {
    x[a] = (x[a] + x[b]) | 0; x[d] ^= x[a]; x[d] = (x[d] << 16) | (x[d] >>> 16);
    x[c] = (x[c] + x[d]) | 0; x[b] ^= x[c]; x[b] = (x[b] << 12) | (x[b] >>> 20);
    x[a] = (x[a] + x[b]) | 0; x[d] ^= x[a]; x[d] = (x[d] << 8) | (x[d] >>> 24);
    x[c] = (x[c] + x[d]) | 0; x[b] ^= x[c]; x[b] = (x[b] << 7) | (x[b] >>> 25);
  };
  for (let off = 0; off < data.length; off += 64) {
    x.set(s);
    for (let r = 0; r < 10; r++) {
      qr(0,4,8,12); qr(1,5,9,13); qr(2,6,10,14); qr(3,7,11,15);
      qr(0,5,10,15); qr(1,6,11,12); qr(2,7,8,13); qr(3,4,9,14);
    }
    for (let i = 0; i < 16; i++) {
      const v = (x[i] + s[i]) | 0;
      blk[i * 4] = v & 255; blk[i * 4 + 1] = (v >>> 8) & 255;
      blk[i * 4 + 2] = (v >>> 16) & 255; blk[i * 4 + 3] = (v >>> 24) & 255;
    }
    s[12] = (s[12] + 1) | 0;
    const lim = Math.min(64, data.length - off);
    for (let i = 0; i < lim; i++) out[off + i] = data[off + i] ^ blk[i];
  }
  return out;
}

function sboxCbcEncrypt(key32, sNonce12, data) {
  const prng = chacha20(key32, sNonce12, new Uint8Array(513));
  const sbox = new Uint8Array(256);
  for (let i = 0; i < 256; i++) sbox[i] = i;
  for (let i = 255; i > 0; i--) {
    const j = ((prng[i * 2] << 8) | prng[i * 2 + 1]) % (i + 1);
    const t = sbox[i]; sbox[i] = sbox[j]; sbox[j] = t;
  }
  const rot = (prng[0] % 7) + 1;
  let prev = prng[512];
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) {
    const s = sbox[(data[i] ^ prev) & 255];
    const c = ((s << rot) | (s >>> (8 - rot))) & 255;
    out[i] = c;
    prev = c;
  }
  return out;
}

async function readMasterBin(filePath) {
  if (!fs.existsSync(filePath)) return null;
  const buf = new Uint8Array(fs.readFileSync(filePath));
  const salt = buf.subarray(0, 32);
  const iv = buf.subarray(32, 44);
  const ct = buf.subarray(44);
  const ikm = await subtle.importKey('raw', enc.encode(VAULT_ARCHIVE_SECRET), 'PBKDF2', false, ['deriveKey']);
  const key = await subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-512' },
    ikm, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
  );
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('MASTER-BIN-V4') }, key, ct);
  return JSON.parse(dec.decode(pt));
}

async function writeMasterBin(filePath, obj) {
  const salt = rb(32);
  const iv = rb(12);
  const ikm = await subtle.importKey('raw', enc.encode(VAULT_ARCHIVE_SECRET), 'PBKDF2', false, ['deriveKey']);
  const key = await subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-512' },
    ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt']
  );
  const ct = new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode('MASTER-BIN-V4') },
    key,
    enc.encode(JSON.stringify(obj))
  ));
  const out = new Uint8Array(32 + 12 + ct.length);
  out.set(salt, 0);
  out.set(iv, 32);
  out.set(ct, 44);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, out);
}

async function decryptArchiveSource(pkg, filename) {
  try {
    const ikm = await subtle.importKey('raw', enc.encode(VAULT_ARCHIVE_SECRET), 'PBKDF2', false, ['deriveKey']);
    const key = await subtle.deriveKey(
      { name: 'PBKDF2', salt: unb64(pkg.salt), iterations: 210000, hash: 'SHA-512' },
      ikm, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
    );
    const pt = await subtle.decrypt(
      { name: 'AES-GCM', iv: unb64(pkg.iv), additionalData: enc.encode('ARCHIVE|' + pkg.slug) },
      key,
      unb64(pkg.ct)
    );
    return dec.decode(pt);
  } catch {
    throw new Error(`La clave VAULT_ARCHIVE_SECRET no coincide con vault-sources/${filename}`);
  }
}

function packPayload(html) {
  const gzBody = new Uint8Array(zlib.gzipSync(Buffer.from(html, 'utf8')));
  const gz = new Uint8Array(1 + gzBody.length);
  gz[0] = 1;
  gz.set(gzBody, 1);

  const pA = 16 + (rb(1)[0] % 80);
  const pB = 16 + (rb(1)[0] % 80);
  const out = new Uint8Array(2 + pA + gz.length + pB);
  out[0] = pA;
  out[1] = pB;
  out.set(rb(pA), 2);
  out.set(gz, 2 + pA);
  out.set(rb(pB), 2 + pA + gz.length);
  return out;
}

async function quadEncryptBinary(payloadBytes, master64, aadStr) {
  const salt = rb(32);
  const ikm = await subtle.importKey('raw', master64, 'HKDF', false, ['deriveBits']);
  const bits = new Uint8Array(await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-512', salt, info: enc.encode('ENC-V4-QUAD') },
    ikm, 128 * 8
  ));
  const k1 = bits.subarray(0, 32);
  const k2 = bits.subarray(32, 64);
  const k3 = bits.subarray(64, 96);
  const k4 = bits.subarray(96, 128);

  const iv1 = rb(12), n2 = rb(12), sn = rb(12), iv4 = rb(12);
  const aad = enc.encode(aadStr);

  const key1 = await subtle.importKey('raw', k1, 'AES-GCM', false, ['encrypt']);
  const ct1 = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: iv1, additionalData: aad }, key1, payloadBytes));

  const ct2 = chacha20(k2, n2, ct1);
  const ct3 = sboxCbcEncrypt(k3, sn, ct2);

  const key4 = await subtle.importKey('raw', k4, 'AES-GCM', false, ['encrypt']);
  const ct4 = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: iv4, additionalData: aad }, key4, ct3));

  return {
    meta: { s: b64(salt), i1: b64(iv1), n2: b64(n2), sn: b64(sn), i4: b64(iv4) },
    ctRaw: ct4
  };
}

async function wrapKeyForDomains(itemKey64, domains) {
  const unique = [...new Set((domains || []).map(normHost).filter(Boolean))];
  if (!unique.length) return null;
  const locks = [];
  for (const dom of unique) {
    const ds = rb(16), di = rb(12);
    const ikm = await subtle.importKey('raw', enc.encode(dom), 'PBKDF2', false, ['deriveKey']);
    const wk = await subtle.deriveKey(
      { name: 'PBKDF2', salt: ds, iterations: 150000, hash: 'SHA-512' },
      ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt']
    );
    const wrapped = await subtle.encrypt({ name: 'AES-GCM', iv: di }, wk, itemKey64);
    locks.push({ s: b64(ds), i: b64(di), w: b64(wrapped) });
  }
  return locks;
}

function packV4Bin(epoch, expiresAt, metaObj, ctRaw) {
  const metaBytes = enc.encode(JSON.stringify(metaObj));
  const total = 21 + metaBytes.length + ctRaw.length;
  const buf = new ArrayBuffer(total);
  const dv = new DataView(buf);
  const u8 = new Uint8Array(buf);
  dv.setUint32(0, 0x5634424E);
  u8[4] = 4;
  dv.setUint32(5, epoch);
  dv.setFloat64(9, expiresAt);
  dv.setUint32(17, metaBytes.length);
  u8.set(metaBytes, 21);
  u8.set(ctRaw, 21 + metaBytes.length);
  return u8;
}

function packV4Key(epoch, kIv, kCt) {
  const total = 21 + kCt.length;
  const buf = new ArrayBuffer(total);
  const dv = new DataView(buf);
  const u8 = new Uint8Array(buf);
  dv.setUint32(0, 0x56344B59);
  u8[4] = 4;
  dv.setUint32(5, epoch);
  u8.set(kIv, 9);
  u8.set(kCt, 21);
  return u8;
}

async function main() {
  const masterBinPath = path.resolve('vault-state/master.bin');
  let prev = null;
  try { prev = await readMasterBin(masterBinPath); } catch {}
  const nextEpoch = Number(prev?.epoch || 0) + 1;

  const newMasterKey = rb(64);
  const masterFingerprint = crypto.createHash('sha256').update(newMasterKey).digest('hex');

  await writeMasterBin(masterBinPath, {
    epoch: nextEpoch,
    masterKeyB64: b64(newMasterKey),
    previousMasterFingerprint: prev?.masterFingerprint || null,
    masterFingerprint,
    rotatedAt: new Date().toISOString()
  });
  console.log(`✅ master.bin rotado -> Epoch #${nextEpoch}`);

  const publicDir = path.resolve('public');
  fs.rmSync(publicDir, { recursive: true, force: true });
  const outV = path.join(publicDir, 'v');
  const outK = path.join(publicDir, 'k');
  fs.mkdirSync(outV, { recursive: true });
  fs.mkdirSync(outK, { recursive: true });
  fs.writeFileSync(path.join(publicDir, '.nojekyll'), '');

  const rootIndex = path.resolve('index.html');
  if (fs.existsSync(rootIndex)) {
    fs.copyFileSync(rootIndex, path.join(publicDir, 'index.html'));
  }

  const sourcesDir = path.resolve('vault-sources');
  const expiresAt = Math.floor(Date.now() + 4.5 * 60 * 60 * 1000);
  let count = 0;

  if (fs.existsSync(sourcesDir)) {
    const files = fs.readdirSync(sourcesDir).filter(f => f.endsWith('.enc.json')).sort();
    for (const file of files) {
      const rawPkg = JSON.parse(fs.readFileSync(path.join(sourcesDir, file), 'utf8'));
      const slug = cleanSlug(rawPkg.slug || file.replace(/\.enc\.json$/, ''));
      const html = await decryptArchiveSource(rawPkg, file);
      const packed = packPayload(html);

      const ikm = await subtle.importKey('raw', newMasterKey, 'HKDF', false, ['deriveBits']);
      const itemKey64 = new Uint8Array(await subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-512', salt: enc.encode('ITEM|' + nextEpoch), info: enc.encode(slug) },
        ikm, 512
      ));

      const aadStr = `V4|${nextEpoch}|${expiresAt}|${slug}`;
      const { meta, ctRaw } = await quadEncryptBinary(packed, itemKey64, aadStr);
      const locks = await wrapKeyForDomains(itemKey64, rawPkg.domains || []);

      const ctHash = new Uint8Array(await subtle.digest('SHA-256', ctRaw));
      const kKey = await subtle.importKey('raw', ctHash, 'AES-GCM', false, ['encrypt']);
      const kIv = rb(12);
      const keyPayload = enc.encode(JSON.stringify(locks ? { locks } : { ek: b64(itemKey64) }));
      const kCt = new Uint8Array(await subtle.encrypt(
        { name: 'AES-GCM', iv: kIv, additionalData: enc.encode(`V4KY|${nextEpoch}|${slug}`) },
        kKey,
        keyPayload
      ));

      const kt = crypto.createHmac('sha256', newMasterKey).update(`${nextEpoch}|${slug}`).digest('hex').slice(0, 24);
      meta.kt = kt;

      const binData = packV4Bin(nextEpoch, expiresAt, meta, ctRaw);
      const keyData = packV4Key(nextEpoch, kIv, kCt);

      fs.writeFileSync(path.join(outV, `${slug}.bin`), binData);
      fs.writeFileSync(path.join(outK, `${kt}.bin`), keyData);
      count++;
      console.log(`🔐 Generado /v/${slug}.bin + /k/${kt}.bin (Epoch #${nextEpoch})`);
    }
  }

  console.log(`🚀 Listo: ${count} item(s)`);
}

main().catch((err) => {
  console.error('❌ Error:', err.message || err);
  process.exit(1);
});
