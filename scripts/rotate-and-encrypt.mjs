// Paso 1: dejalo en true solo para que GitHub Pages publique el panel con el botón de migrar.
// Apenas veas "Manifiesto hw-migration-v7.json verificado", cambialo a false.
const BOOTSTRAP_BEFORE_MANIFEST = true;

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
const sha256Hex = (str) => crypto.createHash('sha256').update(enc.encode(str)).digest('hex');

const cleanSlug = (s) => String(s || '').trim().replace(/\s+/g, '-').replace(/[^a-zA-Z0-9._-]/g, '') || 'player-01';
const normHost = (d) =>
  String(d || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0]
    .split(':')[0]
    .replace(/^www\./, '');
const cleanRpId = (r) =>
  String(r || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0]
    .split(':')[0];

// Transformación exacta de 8 pasadas Ping-Pong FBO (idéntica al shader GLSL ES 3.00)
function rot8(v, k) {
  v &= 255;
  return ((v << k) | (v >>> (8 - k))) & 255;
}

function gpu8PassHash(in32) {
  const cur = Uint8Array.from(in32);
  const nxt = new Uint8Array(32);
  for (let r = 0; r < 8; r++) {
    for (let x = 0; x < 8; x++) {
      const nx = (x + 1 + r) & 7;
      const px = (x ^ (1 + (r & 3))) & 7;
      const ao = x * 4, bo = nx * 4, co = px * 4;
      let k0 = (r + x) & 7; if (k0 === 0) k0 = 1;
      let k1 = (r * 3 + x + 1) & 7; if (k1 === 0) k1 = 3;
      const v0 = (rot8((cur[ao] + cur[bo + 1] + r * 37 + x * 13) & 255, k0) ^ cur[co + 2] ^ 0xA5) & 255;
      const v1 = (rot8((cur[ao + 1] + cur[bo + 2] + v0 + 53) & 255, k1) ^ cur[co + 3] ^ 0x5A) & 255;
      const v2 = rot8(((cur[ao + 2] ^ cur[bo + 3] ^ v1) + cur[co] + r * 19) & 255, k0);
      const v3 = ((cur[ao + 3] + v2 + cur[bo] + cur[co + 1] + 0x9E) & 255) ^ rot8(v0, k1);
      nxt[ao] = v0; nxt[ao + 1] = v1; nxt[ao + 2] = v2; nxt[ao + 3] = v3;
    }
    cur.set(nxt);
  }
  return cur;
}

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

  const tpmHmacHex = execFileSync(
    'tpm2_hmac',
    ['-c', VAULT_TPM_HANDLE, '-g', 'sha256', '--hex'],
    { input: Buffer.concat([Buffer.from('MASTER-BIN-V6-TPM|'), Buffer.from(salt)]), encoding: 'utf8' }
  ).trim();
  const tpmBits = Buffer.from(tpmHmacHex, 'hex');
  const combined = crypto.createHash('sha256').update(swBits).update(tpmBits).digest();
  return subtle.importKey('raw', combined, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

function parseAllowedHardwarePubKeys() {
  const raw = VAULT_HARDWARE_PUBKEYS.trim();
  if (!raw) return [];
  const list = raw.startsWith('[')
    ? JSON.parse(raw)
    : raw.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
  return list.map((spkiB64) => crypto.createPublicKey({ key: Buffer.from(unb64(spkiB64)), format: 'der', type: 'spki' }));
}

function getVerifiedDomains(rawPkg, filename) {
  if (!Array.isArray(rawPkg.domains)) {
    throw new Error(`El campo domains falta o es inválido en ${filename}`);
  }
  const normalized = [...new Set(rawPkg.domains.map(normHost).filter(Boolean))].sort();
  if (
    normalized.length !== rawPkg.domains.length ||
    normalized.some((d, i) => d !== rawPkg.domains[i])
  ) {
    throw new Error(`Lista de dominios manipulada o no canónica en ${filename}`);
  }
  return normalized;
}

function verifyWebAuthnAssertion(sig, canonical, filename, pubKeyObjs) {
  if (!pubKeyObjs.length) {
    throw new Error('VAULT_HARDWARE_PUBKEYS es obligatorio para verificar la firma de dominios.');
  }
  if (!sig || !sig.clientDataJSON || !sig.authenticatorData || !sig.signature) {
    throw new Error(`Falta firma WebAuthn de hardware (hwSig) en ${filename}`);
  }

  const clientDataBuf = Buffer.from(unb64(sig.clientDataJSON));
  const authDataBuf = Buffer.from(unb64(sig.authenticatorData));
  const sigBuf = Buffer.from(unb64(sig.signature));
  if (authDataBuf.length < 37) throw new Error(`authenticatorData inválido en ${filename}`);

  const clientData = JSON.parse(clientDataBuf.toString('utf8'));
  if (clientData.type !== 'webauthn.get') throw new Error(`clientData.type inválido en ${filename}`);

  const expectedChallenge = b64(crypto.createHash('sha256').update(enc.encode(canonical)).digest());
  const chBufA = Buffer.from(String(clientData.challenge || ''));
  const chBufB = Buffer.from(expectedChallenge);
  if (chBufA.length !== chBufB.length || !crypto.timingSafeEqual(chBufA, chBufB)) {
    throw new Error(`Challenge WebAuthn manipulado o dominios alterados en ${filename}`);
  }

  const configuredRp = cleanRpId(VAULT_RP_ID);
  const expectedRpId = configuredRp || cleanRpId(sig.rpId);
  if (!expectedRpId) throw new Error(`Falta rpId en firma WebAuthn de ${filename}`);
  if (configuredRp) {
    const expectedOrigin = `https://${configuredRp}`;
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

  const clientHash = crypto.createHash('sha256').update(clientDataBuf).digest();
  const signedData = Buffer.concat([authDataBuf, clientHash]);
  const verified = pubKeyObjs.some((pubKey) => crypto.verify('sha256', signedData, pubKey, sigBuf));
  if (!verified) {
    throw new Error(`Firma ECDSA P-256 rechazada en ${filename}: llave hardware no autorizada.`);
  }
}

function verifyBatchMigrationManifest(manifestPath, pubKeyObjs) {
  if (!fs.existsSync(manifestPath)) return null;
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (
    manifest.v !== 7 ||
    manifest.type !== 'batch-hw-migration' ||
    !manifest.updatedAt ||
    !manifest.filesHash ||
    !manifest.files ||
    typeof manifest.files !== 'object' ||
    Array.isArray(manifest.files)
  ) {
    throw new Error('Manifiesto hw-migration-v7.json inválido o incompleto.');
  }

  const filesListStr = Object.keys(manifest.files)
    .sort()
    .map((name) => `${name}:${manifest.files[name]}`)
    .join('\n');
  const computedFilesHash = sha256Hex(filesListStr);
  const a = Buffer.from(computedFilesHash);
  const b = Buffer.from(String(manifest.filesHash));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    throw new Error('Manifiesto hw-migration-v7.json manipulado: filesHash no coincide.');
  }

  const manifestCanonical = `7|BATCH-MIGRATION|${manifest.filesHash}|${manifest.updatedAt}`;
  verifyWebAuthnAssertion(manifest.hwSig, manifestCanonical, 'hw-migration-v7.json', pubKeyObjs);
  return manifest.files;
}

function verifyWebAuthnSignature(rawPkg, filename, pubKeyObjs, batchManifestFiles = null) {
  if (rawPkg.v !== 7) {
    throw new Error(`Versión v${rawPkg.v ?? 'desconocida'} rechazada (solo v7 con dominios firmados)`);
  }
  if (!rawPkg.slug || cleanSlug(rawPkg.slug) !== rawPkg.slug) {
    throw new Error(`Slug inválido o ausente en ${filename}`);
  }
  if (!rawPkg.salt || !rawPkg.iv || !rawPkg.ct || !rawPkg.updatedAt) {
    throw new Error(`Faltan campos obligatorios (salt/iv/ct/updatedAt) en ${filename}`);
  }

  const verifiedDomains = getVerifiedDomains(rawPkg, filename);
  const domainsCanonical = verifiedDomains.join(',');
  const canonical = `7|${rawPkg.slug}|${domainsCanonical}|${rawPkg.salt}|${rawPkg.iv}|${rawPkg.ct}|${rawPkg.updatedAt}`;

  try {
    verifyWebAuthnAssertion(rawPkg.hwSig, canonical, filename, pubKeyObjs);
    return { verifiedDomains, authMode: 'hw-direct' };
  } catch (directErr) {
    if (batchManifestFiles && typeof batchManifestFiles[filename] === 'string') {
      const actualHash = Buffer.from(sha256Hex(canonical));
      const expectedHash = Buffer.from(batchManifestFiles[filename]);
      if (actualHash.length === expectedHash.length && crypto.timingSafeEqual(actualHash, expectedHash)) {
        return { verifiedDomains, authMode: 'hw-batch' };
      }
    }
    if (BOOTSTRAP_BEFORE_MANIFEST && !batchManifestFiles) {
      return { verifiedDomains, authMode: 'bootstrap' };
    }
    throw directErr;
  }
}

async function readMasterBin(filePath) {
  if (!fs.existsSync(filePath)) return null;
  const buf = new Uint8Array(fs.readFileSync(filePath));
  const salt = buf.subarray(0, 32);
  const iv = buf.subarray(32, 44);
  const ct = buf.subarray(44);
  const key = await deriveMasterBinWrappingKey(salt);
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('MASTER-BIN-V6') }, key, ct);
  return JSON.parse(dec.decode(pt));
}

async function writeMasterBin(filePath, obj) {
  const salt = rb(32);
  const iv = rb(12);
  const key = await deriveMasterBinWrappingKey(salt);
  const ct = new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode('MASTER-BIN-V6') },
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

async function decryptArchiveSource(pkg, filename, domainsCanonical) {
  try {
    const ikm = await subtle.importKey('raw', enc.encode(VAULT_ARCHIVE_SECRET), 'PBKDF2', false, ['deriveKey']);
    const key = await subtle.deriveKey(
      { name: 'PBKDF2', salt: unb64(pkg.salt), iterations: 210000, hash: 'SHA-512' },
      ikm, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
    );
    const aadStr = `ARCHIVE|${pkg.slug}|${domainsCanonical}`;
    const pt = await subtle.decrypt(
      { name: 'AES-GCM', iv: unb64(pkg.iv), additionalData: enc.encode(aadStr) },
      key,
      unb64(pkg.ct)
    );
    return dec.decode(pt);
  } catch {
    throw new Error(`VAULT_ARCHIVE_SECRET no coincide o dominios alterados en ${filename}`);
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

async function quadEncryptBinaryHw(payloadBytes, itemKey64, aadStr) {
  const salt = rb(32);
  const ikm = await subtle.importKey('raw', itemKey64, 'HKDF', false, ['deriveKey']);
  const drv = (info, alg) => subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-512', salt, info: enc.encode(info) },
    ikm, { name: alg, length: 256 }, false, ['encrypt']
  );

  const [k1, k2, k3, k4] = await Promise.all([
    drv('V6-L1-GCM', 'AES-GCM'),
    drv('V6-L2-CBC', 'AES-CBC'),
    drv('V6-L3-CTR', 'AES-CTR'),
    drv('V6-L4-GCM', 'AES-GCM')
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
  const unique = [...new Set((domains || []).map(normHost).filter(Boolean))].sort();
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

function packV6Bin(epoch, expiresAt, metaObj, ctRaw) {
  const metaBytes = enc.encode(JSON.stringify(metaObj));
  const total = 21 + metaBytes.length + ctRaw.length;
  const buf = new ArrayBuffer(total);
  const dv = new DataView(buf);
  const u8 = new Uint8Array(buf);
  dv.setUint32(0, 0x56364750); // 'V6GP'
  u8[4] = 6;
  dv.setUint32(5, epoch);
  dv.setFloat64(9, expiresAt);
  dv.setUint32(17, metaBytes.length);
  u8.set(metaBytes, 21);
  u8.set(ctRaw, 21 + metaBytes.length);
  return u8;
}

function packV6Key(epoch, kIv, kCt) {
  const total = 21 + kCt.length;
  const buf = new ArrayBuffer(total);
  const dv = new DataView(buf);
  const u8 = new Uint8Array(buf);
  dv.setUint32(0, 0x56364B59); // 'V6KY'
  u8[4] = 6;
  dv.setUint32(5, epoch);
  u8.set(kIv, 9);
  u8.set(kCt, 21);
  return u8;
}

async function main() {
  const hwPubKeys = parseAllowedHardwarePubKeys();
  if (!hwPubKeys.length) {
    throw new Error('VAULT_HARDWARE_PUBKEYS es obligatorio: sin llave pública FIDO2 no se puede verificar la firma de dominios.');
  }

  const tpmActive = useTpm2();
  console.log(`🛡️ Modo V6-GPU | TPM2: ${tpmActive ? 'ACTIVO' : 'Cloud AES-NI'} | FIDO2: OBLIGATORIA (${hwPubKeys.length}) | Solo v7`);

  const sourcesDir = path.resolve('vault-sources');
  const batchManifestFiles = verifyBatchMigrationManifest(
    path.join(sourcesDir, 'hw-migration-v7.json'),
    hwPubKeys
  );
  if (batchManifestFiles) {
    console.log(`📜 Manifiesto hw-migration-v7.json verificado por hardware (${Object.keys(batchManifestFiles).length} hashes).`);
  } else if (BOOTSTRAP_BEFORE_MANIFEST) {
    console.log('⏳ Bootstrap activo: esperando que generes hw-migration-v7.json desde el panel.');
  }

  const files = fs.existsSync(sourcesDir)
    ? fs.readdirSync(sourcesDir).filter(f => f.endsWith('.enc.json')).sort()
    : [];

  const validated = [];
  const errors = [];
  let directCount = 0;
  let batchCount = 0;
  let bootstrapCount = 0;

  for (const file of files) {
    try {
      const rawPkg = JSON.parse(fs.readFileSync(path.join(sourcesDir, file), 'utf8'));
      const { verifiedDomains, authMode } = verifyWebAuthnSignature(rawPkg, file, hwPubKeys, batchManifestFiles);
      const slug = cleanSlug(rawPkg.slug || file.replace(/\.enc\.json$/, ''));
      const html = await decryptArchiveSource(rawPkg, file, verifiedDomains.join(','));
      if (authMode === 'hw-direct') directCount++;
      else if (authMode === 'hw-batch') batchCount++;
      else bootstrapCount++;
      validated.push({ file, verifiedDomains, slug, html, authMode });
    } catch (err) {
      errors.push(`  • ${file}: ${err.message || err}`);
    }
  }

  if (errors.length) {
    throw new Error(`Se rechazaron ${errors.length} archivo(s) en vault-sources/:\n${errors.join('\n')}`);
  }

  console.log(`🔑 Validados v7 -> Firma directa: ${directCount} | Manifiesto FIDO2: ${batchCount} | Bootstrap: ${bootstrapCount}`);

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

  const expiresAt = 4102444800000;
  let count = 0;

  for (const item of validated) {
    const packed = packPayload(item.html);

    const ikm = await subtle.importKey('raw', newMasterKey, 'HKDF', false, ['deriveBits']);
    const itemKey64 = new Uint8Array(await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-512', salt: enc.encode('ITEM|' + nextEpoch), info: enc.encode(item.slug) },
      ikm, 512
    ));

    const aadStr = `V6|${nextEpoch}|${expiresAt}|${item.slug}`;
    const { meta, ctRaw } = await quadEncryptBinaryHw(packed, itemKey64, aadStr);
    const locks = await wrapKeyForDomains(itemKey64, item.verifiedDomains);

    const ctHash = new Uint8Array(await subtle.digest('SHA-256', ctRaw));
    const gpuKeyBytes = gpu8PassHash(ctHash);
    const kKey = await subtle.importKey('raw', gpuKeyBytes, 'AES-GCM', false, ['encrypt']);
    const kIv = rb(12);
    const keyPayload = enc.encode(JSON.stringify(locks ? { locks } : { ek: b64(itemKey64) }));
    const kCt = new Uint8Array(await subtle.encrypt(
      { name: 'AES-GCM', iv: kIv, additionalData: enc.encode(`V6KY|${nextEpoch}|${item.slug}`) },
      kKey,
      keyPayload
    ));

    itemKey64.fill(0);
    gpuKeyBytes.fill(0);

    const kt = crypto.createHmac('sha256', newMasterKey).update(`${nextEpoch}|${item.slug}`).digest('hex').slice(0, 24);
    meta.kt = kt;

    fs.writeFileSync(path.join(outV, `${item.slug}.bin`), packV6Bin(nextEpoch, expiresAt, meta, ctRaw));
    fs.writeFileSync(path.join(outK, `${kt}.bin`), packV6Key(nextEpoch, kIv, kCt));
    count++;
    console.log(`🔐 Generado V6-GPU (${item.authMode}) /v/${item.slug}.bin + /k/${kt}.bin (Epoch #${nextEpoch})`);
  }

  newMasterKey.fill(0);
  console.log(`🚀 Listo V6-GPU: ${count} item(s)`);
}

main().catch((err) => {
  console.error('❌ Error:', err.message || err);
  process.exit(1);
});
