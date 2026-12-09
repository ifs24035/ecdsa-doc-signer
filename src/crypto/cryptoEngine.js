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

export async function generateECDSAKeyPair(ownerName) {
  const keyPair = await window.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );

  const publicJwk = await window.crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const privateJwk = await window.crypto.subtle.exportKey("jwk", keyPair.privateKey);
  const spkiBuffer = await window.crypto.subtle.exportKey("spki", keyPair.publicKey);
  const pkcs8Buffer = await window.crypto.subtle.exportKey("pkcs8", keyPair.privateKey);

  return {
    id: crypto.randomUUID(),
    owner: ownerName.trim() || "Anonymous User",
    curve: "NIST P-256 (secp256r1)",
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

export async function computeDocumentSHA256(fileBuffer) {
  const hashBuffer = await window.crypto.subtle.digest("SHA-256", fileBuffer);
  return {
    hex: bufferToHex(hashBuffer),
    base64: bufferToBase64(hashBuffer),
  };
}

export async function signDocument(fileBuffer, fileName, privateJwk, signerIdentity) {
  const privateKey = await window.crypto.subtle.importKey(
    "jwk",
    privateJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );

  const digest = await computeDocumentSHA256(fileBuffer);

  // Web Crypto API membangkitkan nonce (k) secara otomatis via CSPRNG
  // dan mengembalikan 64-byte IEEE P1363 (32-byte r || 32-byte s)
  const signatureBuffer = await window.crypto.subtle.sign(
    { name: "ECDSA", hash: { name: "SHA-256" } },
    privateKey,
    fileBuffer
  );

  const sigBytes = new Uint8Array(signatureBuffer);
  const rBytes = sigBytes.slice(0, 32);
  const sBytes = sigBytes.slice(32, 64);

  const publicJwk = {
    kty: privateJwk.kty,
    crv: privateJwk.crv,
    x: privateJwk.x,
    y: privateJwk.y,
  };

  return {
    version: "1.0",
    algorithm: "ECDSA-SHA256",
    curve: "NIST P-256 (secp256r1)",
    signer: signerIdentity || "Unknown Signer",
    documentName: fileName,
    timestamp: new Date().toISOString(),
    documentHash: {
      algorithm: "SHA-256",
      hex: digest.hex,
      base64: digest.base64,
    },
    signature: {
      rHex: bufferToHex(rBytes.buffer),
      sHex: bufferToHex(sBytes.buffer),
      rBase64: bufferToBase64(rBytes.buffer),
      sBase64: bufferToBase64(sBytes.buffer),
      rawBase64: bufferToBase64(signatureBuffer),
    },
    signerPublicKey: publicJwk,
  };
}

export async function verifyDocument(fileBuffer, signaturePayload, publicJwk) {
  const recalculatedDigest = await computeDocumentSHA256(fileBuffer);

  const publicKey = await window.crypto.subtle.importKey(
    "jwk",
    publicJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );

  const signatureBuffer = base64ToBuffer(signaturePayload.signature.rawBase64);

  const isValid = await window.crypto.subtle.verify(
    { name: "ECDSA", hash: { name: "SHA-256" } },
    publicKey,
    signatureBuffer,
    fileBuffer
  );

  return {
    isValid,
    recalculatedHashHex: recalculatedDigest.hex,
    recalculatedHashBase64: recalculatedDigest.base64,
    originalHashHex: signaturePayload.documentHash?.hex || "-",
    hashMatches: recalculatedDigest.hex === signaturePayload.documentHash?.hex,
    signatureRHex: signaturePayload.signature?.rHex || "-",
    signatureSHex: signaturePayload.signature?.sHex || "-",
    publicKeyQ: {
      xHex: base64UrlToHex(publicJwk.x),
      yHex: base64UrlToHex(publicJwk.y),
    },
  };
}