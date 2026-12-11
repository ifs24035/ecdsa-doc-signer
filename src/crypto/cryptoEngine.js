// =============================================================================
// cryptoEngine.js — Mesin kriptografi aplikasi (SHA-256 + ECDSA NIST P-256)
// Seluruh operasi memakai Web Crypto API (window.crypto.subtle) di sisi klien.
//
// Versi berkas tanda tangan 2.0 memuat DUA tanda tangan ECDSA:
//   1. signature          -> tanda tangan atas isi dokumen (e = SHA-256(M)).
//                            Inilah pasangan (r, s) utama sesuai panduan proyek.
//   2. metadataSignature  -> tanda tangan atas manifest metadata (nama dokumen,
//                            hash dokumen, identitas, timestamp, kunci publik),
//                            sehingga metadata tidak dapat diubah tanpa ketahuan.
// Berkas versi 1.0 (tanpa metadataSignature) tetap dapat diverifikasi.
// =============================================================================

const ECDSA_PARAMS = { name: "ECDSA", namedCurve: "P-256" };
const SIGN_PARAMS = { name: "ECDSA", hash: { name: "SHA-256" } };
const CURVE_LABEL = "NIST P-256 (secp256r1)";
const SIGNATURE_FORMAT_VERSION = "2.0";

// -----------------------------------------------------------------------------
// Utilitas konversi
// -----------------------------------------------------------------------------
export function bufferToHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function bufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return window.btoa(binary);
}

export function base64ToBuffer(base64) {
  const binary = window.atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

export function base64UrlToHex(base64url) {
  const base64 = base64url.replace(/-/g, "+").replace(/_/g, "/");
  const pad = base64.length % 4 === 0 ? "" : "=".repeat(4 - (base64.length % 4));
  return bufferToHex(base64ToBuffer(base64 + pad));
}

function formatAsPem(base64String, label) {
  const lines = base64String.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----`;
}

function pemToBuffer(pemText, label) {
  const pattern = new RegExp(`-----BEGIN ${label}-----([\\s\\S]*?)-----END ${label}-----`);
  const match = pemText.match(pattern);
  if (!match) {
    throw new Error(`Berkas PEM tidak memuat blok "${label}".`);
  }
  return base64ToBuffer(match[1].replace(/\s+/g, ""));
}

function parseJsonKey(text) {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error("Format berkas kunci tidak dikenali. Gunakan berkas .jwk/.json atau .pem.");
  }
}

function extractPublicJwk(jwk) {
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
}

// -----------------------------------------------------------------------------
// Impor kunci dari berkas (.jwk / .json / .pem)
// -----------------------------------------------------------------------------

/**
 * Membaca isi berkas kunci privat (.jwk/.json atau .pem PKCS#8) dan
 * mengembalikan { jwk, owner }. Kunci diimpor ke Web Crypto agar
 * validitasnya sebagai kunci ECDSA P-256 benar-benar diperiksa.
 */
export async function parsePrivateKeyFile(text) {
  const trimmed = text.trim();

  if (trimmed.startsWith("-----BEGIN")) {
    if (!trimmed.includes("-----BEGIN PRIVATE KEY-----")) {
      throw new Error("Berkas PEM harus berformat PKCS#8 (-----BEGIN PRIVATE KEY-----).");
    }
    const der = pemToBuffer(trimmed, "PRIVATE KEY");
    // extractable = true hanya agar koordinat publik (x, y) dapat dibaca
    // dari JWK; kunci tetap hanya berada di memori browser.
    const key = await window.crypto.subtle.importKey("pkcs8", der, ECDSA_PARAMS, true, ["sign"]);
    const jwk = await window.crypto.subtle.exportKey("jwk", key);
    return { jwk, owner: "" };
  }

  const parsed = parseJsonKey(trimmed);
  const jwk = parsed.privateJwk || parsed;
  if (!jwk.d || jwk.kty !== "EC" || jwk.crv !== "P-256") {
    throw new Error("Berkas bukan Private Key ECDSA P-256 yang valid.");
  }
  await window.crypto.subtle.importKey("jwk", jwk, ECDSA_PARAMS, false, ["sign"]);
  return { jwk, owner: parsed.owner || "" };
}

/**
 * Membaca isi berkas kunci publik (.jwk/.json atau .pem SPKI) dan
 * mengembalikan JWK publik { kty, crv, x, y }.
 */
export async function parsePublicKeyFile(text) {
  const trimmed = text.trim();

  if (trimmed.startsWith("-----BEGIN")) {
    if (!trimmed.includes("-----BEGIN PUBLIC KEY-----")) {
      throw new Error("Berkas PEM harus berformat SPKI (-----BEGIN PUBLIC KEY-----).");
    }
    const der = pemToBuffer(trimmed, "PUBLIC KEY");
    const key = await window.crypto.subtle.importKey("spki", der, ECDSA_PARAMS, true, ["verify"]);
    return extractPublicJwk(await window.crypto.subtle.exportKey("jwk", key));
  }

  const parsed = parseJsonKey(trimmed);
  const jwk = parsed.publicJwk || parsed.signerPublicKey || parsed;
  if (jwk.d) {
    throw new Error("Berkas ini adalah Private Key. Unggah Public Key pengirim, bukan kunci privat.");
  }
  if (!jwk.x || !jwk.y || jwk.kty !== "EC" || jwk.crv !== "P-256") {
    throw new Error("Berkas bukan Public Key ECDSA P-256 yang valid.");
  }
  await window.crypto.subtle.importKey("jwk", extractPublicJwk(jwk), ECDSA_PARAMS, false, ["verify"]);
  return extractPublicJwk(jwk);
}

// -----------------------------------------------------------------------------
// Pembangkitan kunci
// -----------------------------------------------------------------------------
export async function generateECDSAKeyPair(ownerName) {
  const keyPair = await window.crypto.subtle.generateKey(ECDSA_PARAMS, true, ["sign", "verify"]);

  const publicJwk = await window.crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const privateJwk = await window.crypto.subtle.exportKey("jwk", keyPair.privateKey);
  const spkiBuffer = await window.crypto.subtle.exportKey("spki", keyPair.publicKey);
  const pkcs8Buffer = await window.crypto.subtle.exportKey("pkcs8", keyPair.privateKey);

  return {
    id: crypto.randomUUID(),
    owner: ownerName.trim() || "Anonymous User",
    curve: CURVE_LABEL,
    createdAt: new Date().toISOString(),
    publicJwk,
    privateJwk,
    publicPem: formatAsPem(bufferToBase64(spkiBuffer), "PUBLIC KEY"),
    privatePem: formatAsPem(bufferToBase64(pkcs8Buffer), "PRIVATE KEY"),
    coordinatesQ: {
      xHex: base64UrlToHex(publicJwk.x),
      yHex: base64UrlToHex(publicJwk.y),
    },
  };
}

// -----------------------------------------------------------------------------
// Hash dokumen
// -----------------------------------------------------------------------------
export async function computeDocumentSHA256(fileBuffer) {
  const hashBuffer = await window.crypto.subtle.digest("SHA-256", fileBuffer);
  return {
    hex: bufferToHex(hashBuffer),
    base64: bufferToBase64(hashBuffer),
  };
}

// -----------------------------------------------------------------------------
// Manifest metadata (urutan kunci tetap = representasi kanonis)
// -----------------------------------------------------------------------------
function buildMetadataManifest({
  version,
  algorithm,
  curve,
  documentName,
  documentHashHex,
  signer,
  timestamp,
  signerPublicKey,
}) {
  const manifest = {
    version,
    algorithm,
    curve,
    documentName,
    documentHash: documentHashHex,
    signer,
    timestamp,
    signerPublicKey: {
      kty: signerPublicKey.kty,
      crv: signerPublicKey.crv,
      x: signerPublicKey.x,
      y: signerPublicKey.y,
    },
  };
  return new TextEncoder().encode(JSON.stringify(manifest));
}

// -----------------------------------------------------------------------------
// Penandatanganan (Sisi Alice)
// -----------------------------------------------------------------------------
export async function signDocument(fileBuffer, fileName, privateJwk, signerIdentity) {
  const privateKey = await window.crypto.subtle.importKey(
    "jwk",
    privateJwk,
    ECDSA_PARAMS,
    false, // non-extractable: kunci tidak dapat dibaca ulang dari objek ini
    ["sign"]
  );

  const digest = await computeDocumentSHA256(fileBuffer);

  // (1) Tanda tangan dokumen. Web Crypto menghitung e = SHA-256(M) secara
  //     internal, membangkitkan nonce k dengan CSPRNG, lalu mengembalikan
  //     64 byte format IEEE P1363: r (32 byte) || s (32 byte).
  const signatureBuffer = await window.crypto.subtle.sign(SIGN_PARAMS, privateKey, fileBuffer);
  const sigBytes = new Uint8Array(signatureBuffer);
  const rBytes = sigBytes.slice(0, 32);
  const sBytes = sigBytes.slice(32, 64);

  const publicJwk = extractPublicJwk(privateJwk);
  const metadata = {
    version: SIGNATURE_FORMAT_VERSION,
    algorithm: "ECDSA-SHA256",
    curve: CURVE_LABEL,
    documentName: fileName,
    documentHashHex: digest.hex,
    signer: (signerIdentity || "").trim() || "Unknown Signer",
    timestamp: new Date().toISOString(),
    signerPublicKey: publicJwk,
  };

  // (2) Tanda tangan metadata: melindungi identitas, timestamp, nama dokumen,
  //     dan hash dokumen yang tercatat dari manipulasi.
  const metadataSignatureBuffer = await window.crypto.subtle.sign(
    SIGN_PARAMS,
    privateKey,
    buildMetadataManifest(metadata)
  );

  return {
    version: metadata.version,
    algorithm: metadata.algorithm,
    curve: metadata.curve,
    signer: metadata.signer,
    documentName: metadata.documentName,
    timestamp: metadata.timestamp,
    documentHash: {
      algorithm: "SHA-256",
      hex: digest.hex,
      base64: digest.base64,
    },
    signature: {
      rHex: bufferToHex(rBytes),
      sHex: bufferToHex(sBytes),
      rBase64: bufferToBase64(rBytes),
      sBase64: bufferToBase64(sBytes),
      rawBase64: bufferToBase64(signatureBuffer),
    },
    metadataSignature: {
      covers: ["version", "algorithm", "curve", "documentName", "documentHash", "signer", "timestamp", "signerPublicKey"],
      rawBase64: bufferToBase64(metadataSignatureBuffer),
    },
    signerPublicKey: publicJwk,
  };
}

// -----------------------------------------------------------------------------
// Verifikasi (Sisi Bob)
// -----------------------------------------------------------------------------

/**
 * Kode status hasil verifikasi:
 *  VALID               : dokumen utuh, (r,s) sah untuk kunci Q, metadata utuh.
 *  TAMPERED            : hash dokumen berubah dan nama berkas sama dengan yang
 *                        tercatat -> isi dokumen dimodifikasi setelah ditandatangani.
 *  OTHER_DOCUMENT      : hash tidak cocok dan nama berkas berbeda -> berkas
 *                        tanda tangan kemungkinan milik dokumen lain.
 *  WRONG_KEY           : hash dokumen cocok, tetapi (r,s) gagal diverifikasi
 *                        dengan kunci Q yang dipilih -> pemalsuan identitas.
 *  METADATA_TAMPERED   : (r,s) dokumen sah, tetapi metadata berkas tanda tangan
 *                        (identitas/timestamp/hash tercatat) telah diubah.
 */
export async function verifyDocument(fileBuffer, fileName, signaturePayload, publicJwk) {
  const recalculatedDigest = await computeDocumentSHA256(fileBuffer);

  const publicKey = await window.crypto.subtle.importKey(
    "jwk",
    extractPublicJwk(publicJwk),
    ECDSA_PARAMS,
    false,
    ["verify"]
  );

  // (1) Verifikasi ECDSA atas isi dokumen: e' = SHA-256(M'), (r,s), dan Q
  //     dimasukkan ke algoritma verifikasi; hasil true berarti v = r.
  const documentSignatureValid = await window.crypto.subtle.verify(
    SIGN_PARAMS,
    publicKey,
    base64ToBuffer(signaturePayload.signature.rawBase64),
    fileBuffer
  );

  // (2) Verifikasi tanda tangan metadata (hanya ada pada berkas versi 2.0).
  let metadataValid = null; // null = tidak tersedia (berkas versi lama)
  if (signaturePayload.metadataSignature?.rawBase64) {
    try {
      metadataValid = await window.crypto.subtle.verify(
        SIGN_PARAMS,
        publicKey,
        base64ToBuffer(signaturePayload.metadataSignature.rawBase64),
        buildMetadataManifest({
          version: signaturePayload.version,
          algorithm: signaturePayload.algorithm,
          curve: signaturePayload.curve,
          documentName: signaturePayload.documentName,
          documentHashHex: signaturePayload.documentHash?.hex,
          signer: signaturePayload.signer,
          timestamp: signaturePayload.timestamp,
          signerPublicKey: signaturePayload.signerPublicKey || {},
        })
      );
    } catch {
      metadataValid = false;
    }
  }

  const originalHashHex = signaturePayload.documentHash?.hex || "-";
  const hashMatches = recalculatedDigest.hex === originalHashHex;
  const recordedDocumentName = signaturePayload.documentName || "";
  const documentNameMatches = !recordedDocumentName || recordedDocumentName === fileName;

  const declaredKey = signaturePayload.signerPublicKey;
  const keyMatchesDeclared =
    !declaredKey || (declaredKey.x === publicJwk.x && declaredKey.y === publicJwk.y);

  // Status akhir: VALID hanya jika SEMUA pemeriksaan lolos, sehingga banner
  // utama dan kartu diagnostik tidak pernah saling bertentangan.
  let status;
  if (documentSignatureValid && hashMatches && metadataValid !== false) {
    status = "VALID";
  } else if (documentSignatureValid) {
    status = "METADATA_TAMPERED";
  } else if (!hashMatches) {
    status = documentNameMatches ? "TAMPERED" : "OTHER_DOCUMENT";
  } else {
    status = "WRONG_KEY";
  }

  return {
    status,
    isValid: status === "VALID",
    documentSignatureValid,
    metadataValid,
    hashMatches,
    documentNameMatches,
    recordedDocumentName: recordedDocumentName || "-",
    uploadedDocumentName: fileName,
    keyMatchesDeclared,
    recalculatedHashHex: recalculatedDigest.hex,
    recalculatedHashBase64: recalculatedDigest.base64,
    originalHashHex,
    signatureRHex: signaturePayload.signature?.rHex || "-",
    signatureSHex: signaturePayload.signature?.sHex || "-",
    publicKeyQ: {
      xHex: base64UrlToHex(publicJwk.x),
      yHex: base64UrlToHex(publicJwk.y),
    },
  };
}