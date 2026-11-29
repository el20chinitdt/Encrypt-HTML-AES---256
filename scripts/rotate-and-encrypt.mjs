import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';

const { subtle } = globalThis.crypto;
const enc = new TextEncoder();
const dec = new TextDecoder();

const {
  VAULT_ARCHIVE_SECRET,
  VAULT_HARDWARE_PUBKEYS = '',
  VAULT_RP_ID = '',
  VAULT_HW_MODE = 'auto',
  VAULT_TPM_HANDLE = '0x81010002'
} = process.env;

if (!VAULT_ARCHIVE_SECRET) {
  throw new Error('Falta el Secret VAULT_ARCHIVE_SECRET en GitHub Actions.');
}

const toUrlSafe = (b64str) => b64str.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64 = (buf) => toUrlSafe(Buffer.from(buf).toString('base64'));
const unb64 = (str) => new Uint8Array(Buffer.from(String(str || '').replace(/-/g, '+').replace(/_/g, '/'), 'base64'));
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

// --- Integración opcional con Hardware TPM 2.0 físico (Self-Hosted Runner) ---
function useTpm2() {
  if (VAULT_HW_MODE === 'tpm2') {
    if (!fs.existsSync('/dev/tpmrm0')) {
      throw new Error('VAULT_HW_MODE=tpm2 exige /dev/tpmrm0 físico (fail-closed).');
    }
    return true;
  }
  return false;
}

function getHardwareEntropy64() {
  const swRand = rb(64);
  if (!useTpm2()) return swRand;
  const hex = execFileSync('tpm2_getrandom', ['64', '--hex'], { encoding: 'utf8' }).trim();
  const hwRand = Buffer.from(hex, 'hex');
  if (hwRand.length !== 64) throw new Error('tpm2_getrandom devolvió longitud inválida.');
  // Mezclamos TRNG físico del TPM + CSPRNG del kernel vía SHA-512
  return new Uint8Array(crypto.createHash('sha512').update(swRand).update(hwRand).digest());
}

async function deriveMasterBinWrappingKey(salt) {
  const ikmBase = await subtle.importKey('raw', enc.encode(VAULT_ARCHIVE_SECRET), 'PBKDF2', false, ['deriveBits']);
  const swBits = new Uint8Array(await subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-512' },
    ikmBase, 256
  ));

  if (!useTpm2()) {
    return subtle.importKey('raw', swBits, 'AES-GCM', false, ['encrypt', 'decrypt']);
  }

  // En modo TPM 2.0, el chip firma el salt con su clave primaria persistente no-extraíble
  const tpmHmacHex = execFileSync(
    'tpm2_hmac',
    ['-c', VAULT_TPM_HANDLE, '-g', 'sha256', '--hex'],
    { input: Buffer.concat([Buffer.from('MASTER-BIN-V5-TPM|'), Buffer.from(salt)]), encoding: 'utf8' }
  ).trim();
  const tpmBits = Buffer.from(tpmHmacHex, 'hex');
  const combined = crypto.createHash('sha256').update(swBits).update(tpmBits).digest();
  return subtle.importKey('raw', combined, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

// --- Verificación de Firma de Hardware WebAuthn (ECDSA P-256) ---
function parseAllowedHardwarePubKeys() {
  const raw = VAULT_HARDWARE_PUBKEYS.trim();
  if (!raw) return [];
  let list;
  if (raw.startsWith('[')) {
    list = JSON.parse(raw);
  } else {
    list = raw.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
  }
  return list.map((spkiB64) => {
    const der = Buffer.from(unb64(spkiB64));
    return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
  });
}

function verifyWebAuthnSignature(rawPkg, filename, pubKeyObjs) {
  if (!pubKeyObjs.length) return; // Sin llaves configuradas -> no obligatorio
  const sig = rawPkg.hwSig;
  if (!sig || !sig.clientDataJSON || !sig.authenticatorData || !sig.signature) {
    throw new Error(`Falta firma WebAuthn de hardware (hwSig) en vault-sources/${filename}`);
  }

  const clientDataBuf = Buffer.from(unb64(sig.clientDataJSON));
  const authDataBuf = Buffer.from(unb64(sig.authenticatorData));
  const sigBuf = Buffer.from(unb64(sig.signature));

  if (authDataBuf.length < 37) {
    throw new Error(`authenticatorData inválido en ${filename}`);
  }

  const clientData = JSON.parse(clientDataBuf.toString('utf8'));
  if (clientData.type !== 'webauthn.get') {
    throw new Error(`clientData.type inválido en ${filename}`);
  }

  // Verificar challenge == SHA-256(v|slug|ct|updatedAt)
  const pkgVer = rawPkg.v ?? 4;
  const canonical = `${pkgVer}|${rawPkg.slug}|${rawPkg.ct}|${rawPkg.updatedAt}`;
  const expectedChallenge = b64(crypto.createHash('sha256').update(enc.encode(canonical)).digest());
  const chBufA = Buffer.from(String(clientData.challenge || ''));
  const chBufB = Buffer.from(expectedChallenge);
  if (chBufA.length !== chBufB.length || !crypto.timingSafeEqual(chBufA, chBufB)) {
    throw new Error(`Challenge WebAuthn manipulado o no coincide con el payload en ${filename}`);
  }

  // Verificar rpIdHash y flags UP (0x01) + UV (0x04 = verificación biométrica/PIN en hardware)
  const expectedRpId = VAULT_RP_ID.trim() || String(sig.rpId || '').trim();
  if (!expectedRpId) {
    throw new Error(`Falta rpId en firma WebAuthn de ${filename}`);
  }
  if (VAULT_RP_ID.trim()) {
    const expectedOrigin = `https://${VAULT_RP_ID.trim()}`;
    if (clientData.origin !== expectedOrigin) {
      throw new Error(`Origin WebAuthn (${clientData.origin}) no coincide con VAULT_RP_ID (${expectedOrigin})`);
    }
  }
  const expectedRpHash = crypto.createHash('sha256').update(expectedRpId).digest();
  if (!crypto.timingSafeEqual(authDataBuf.subarray(0, 32), expectedRpHash)) {
    throw new Error(`rpIdHash no coincide con ${expectedRpId} en ${filename}`);
  }

  const flags = authDataBuf[32];
  if ((flags & 0x01) !== 0x01 || (flags & 0x04) !== 0x04) {
    throw new Error(`El autenticador no confirmó presencia ni verificación de usuario (UP+UV) en ${filename}`);
  }

  // signedData = authenticatorData || SHA-256(clientDataJSON)
  const clientHash = crypto.createHash('sha256').update(clientDataBuf).digest();
  const signedData = Buffer.concat([authDataBuf, clientHash]);

  const verified = pubKeyObjs.some((pubKey) => crypto.verify('sha256', signedData, pubKey, sigBuf));
  if (!verified) {
    throw new Error(`Firma ECDSA P-256 rechazada para vault-sources/${filename}: llave hardware no autorizada.`);
  }
}

// --- Gestión de master.bin ---
async function readMasterBin(filePath) {
  if (!fs.existsSync(filePath)) return null;
  const buf = new Uint8Array(fs.readFileSync(filePath));
  const salt = buf.subarray(0, 32);
  const iv = buf.subarray(32, 44);
  const ct = buf.subarray(44);
  const key = await deriveMasterBinWrappingKey(salt);
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('MASTER-BIN-V5') }, key, ct);
  return JSON.parse(dec.decode(pt));
}

async function writeMasterBin(filePath, obj) {
  const salt = rb(32);
  const iv = rb(12);
  const key = await deriveMasterBinWrappingKey(salt);
  const ct = new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode('MASTER-BIN-V5') },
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

// --- Cifrado V5-HW (4 Capas nativas aceleradas por silicio + HKDF no-extraíble) ---
async function quadEncryptBinaryHw(payloadBytes, itemKey64, aadStr) {
  const salt = rb(32);
  const ikm = await subtle.importKey('raw', itemKey64, 'HKDF', false, ['deriveKey']);
  const drv = (info, alg) => subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-512', salt, info: enc.encode(info) },
    ikm, { name: alg, length: 256 }, false, ['encrypt']
  );

  const [k1, k2, k3, k4] = await Promise.all([
    drv('V5-L1-GCM', 'AES-GCM'),
    drv('V5-L2-CBC', 'AES-CBC'),
    drv('V5-L3-CTR', 'AES-CTR'),
    drv('V5-L4-GCM', 'AES-GCM')
  ]);

  const i1 = rb(12), i2 = rb(16), c3 = rb(16), i4 = rb(12);
  const aad = enc.encode(aadStr);

  const ct1 = await subtle.encrypt({ name: 'AES-GCM', iv: i1, additionalData: aad }, k1, payloadBytes);
  const ct2 = await subtle.encrypt({ name: 'AES-CBC', iv: i2 }, k2, ct1);
  const ct3 = await subtle.encrypt({ name: 'AES-CTR', counter: c3, length: 64 }, k3, ct2);
  const ct4 = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: i4, additionalData: aad }, k4, ct3));

  return {
    meta: { s: b64(salt), i1: b64(i1), i2: b64(i2), c3: b64(c3), i4: b64(i4) },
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

function packV5Bin(epoch, expiresAt, metaObj, ctRaw) {
  const metaBytes = enc.encode(JSON.stringify(metaObj));
  const total = 21 + metaBytes.length + ctRaw.length;
  const buf = new ArrayBuffer(total);
  const dv = new DataView(buf);
  const u8 = new Uint8Array(buf);
  dv.setUint32(0, 0x56354857); // 'V5HW'
  u8[4] = 5;
  dv.setUint32(5, epoch);
  dv.setFloat64(9, expiresAt);
  dv.setUint32(17, metaBytes.length);
  u8.set(metaBytes, 21);
  u8.set(ctRaw, 21 + metaBytes.length);
  return u8;
}

function packV5Key(epoch, kIv, kCt) {
  const total = 21 + kCt.length;
  const buf = new ArrayBuffer(total);
  const dv = new DataView(buf);
  const u8 = new Uint8Array(buf);
  dv.setUint32(0, 0x56354B59); // 'V5KY'
  u8[4] = 5;
  dv.setUint32(5, epoch);
  u8.set(kIv, 9);
  u8.set(kCt, 21);
  return u8;
}

async function main() {
  const hwPubKeys = parseAllowedHardwarePubKeys();
  const tpmActive = useTpm2();
  console.log(`🛡️ Modo V5-HW | TPM2 físico: ${tpmActive ? 'ACTIVO (/dev/tpmrm0)' : 'No (Runner Cloud AES-NI)'} | Verificación FIDO2: ${hwPubKeys.length ? `OBLIGATORIA (${hwPubKeys.length} llave/s)` : 'Opcional (VAULT_HARDWARE_PUBKEYS vacío)'}`);

  const masterBinPath = path.resolve('vault-state/master.bin');
  let prev = null;
  try { prev = await readMasterBin(masterBinPath); } catch {}
  const nextEpoch = Number(prev?.epoch || 0) + 1;

  const newMasterKey = getHardwareEntropy64();
  const masterFingerprint = crypto.createHash('sha256').update(newMasterKey).digest('hex');

  await writeMasterBin(masterBinPath, {
    epoch: nextEpoch,
    masterKeyB64: b64(newMasterKey),
    previousMasterFingerprint: prev?.masterFingerprint || null,
    masterFingerprint,
    tpmBound: tpmActive,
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

      // 1. Verificación obligatoria de firma de llave física si VAULT_HARDWARE_PUBKEYS está configurado
      verifyWebAuthnSignature(rawPkg, file, hwPubKeys);

      const slug = cleanSlug(rawPkg.slug || file.replace(/\.enc\.json$/, ''));
      const html = await decryptArchiveSource(rawPkg, file);
      const packed = packPayload(html);

      const ikm = await subtle.importKey('raw', newMasterKey, 'HKDF', false, ['deriveBits']);
      const itemKey64 = new Uint8Array(await subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-512', salt: enc.encode('ITEM|' + nextEpoch), info: enc.encode(slug) },
        ikm, 512
      ));

      const aadStr = `V5|${nextEpoch}|${expiresAt}|${slug}`;
      const { meta, ctRaw } = await quadEncryptBinaryHw(packed, itemKey64, aadStr);
      const locks = await wrapKeyForDomains(itemKey64, rawPkg.domains || []);

      const ctHash = new Uint8Array(await subtle.digest('SHA-256', ctRaw));
      const kKey = await subtle.importKey('raw', ctHash, 'AES-GCM', false, ['encrypt']);
      const kIv = rb(12);
      const keyPayload = enc.encode(JSON.stringify(locks ? { locks } : { ek: b64(itemKey64) }));
      const kCt = new Uint8Array(await subtle.encrypt(
        { name: 'AES-GCM', iv: kIv, additionalData: enc.encode(`V5KY|${nextEpoch}|${slug}`) },
        kKey,
        keyPayload
      ));

      itemKey64.fill(0);

      const kt = crypto.createHmac('sha256', newMasterKey).update(`${nextEpoch}|${slug}`).digest('hex').slice(0, 24);
      meta.kt = kt;

      const binData = packV5Bin(nextEpoch, expiresAt, meta, ctRaw);
      const keyData = packV5Key(nextEpoch, kIv, kCt);

      fs.writeFileSync(path.join(outV, `${slug}.bin`), binData);
      fs.writeFileSync(path.join(outK, `${kt}.bin`), keyData);
      count++;
      console.log(`🔐 Generado /v/${slug}.bin + /k/${kt}.bin (Epoch #${nextEpoch}${hwPubKeys.length ? ' [HW-VERIFIED]' : ''})`);
    }
  }

  newMasterKey.fill(0);
  console.log(`🚀 Listo V5-HW: ${count} item(s)`);
}

main().catch((err) => {
  console.error('❌ Error:', err.message || err);
  process.exit(1);
});
