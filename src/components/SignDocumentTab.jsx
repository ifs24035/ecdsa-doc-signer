import React, { useState } from "react";
import { FileSignature, Upload, Download, CheckCircle2, AlertCircle, Copy, Check } from "lucide-react";
import { signDocument, base64UrlToHex, parsePrivateKeyFile } from "../crypto/cryptoEngine";

export default function SignDocumentTab({ onInspect }) {
  const [docFile, setDocFile] = useState(null);
  const [privateKeyData, setPrivateKeyData] = useState(null);
  const [privateKeyName, setPrivateKeyName] = useState("");
  const [signerName, setSignerName] = useState("");
  const [signatureResult, setSignatureResult] = useState(null);
  const [copiedJson, setCopiedJson] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const handlePrivateKeyUpload = async (e) => {
    setError("");
    setSignatureResult(null);
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      // Mendukung .jwk/.json (hasil unduhan aplikasi) dan .pem (PKCS#8)
      const { jwk, owner } = await parsePrivateKeyFile(await file.text());
      setPrivateKeyData(jwk);
      setPrivateKeyName(file.name);
      if (owner && !signerName) {
        setSignerName(owner);
      }
    } catch (err) {
      setPrivateKeyData(null);
      setPrivateKeyName("");
      setError(err.message || "Gagal membaca file Private Key.");
    } finally {
      e.target.value = "";
    }
  };

  const handleSign = async (e) => {
    e.preventDefault();
    setError("");
    if (!docFile || !privateKeyData) {
      setError("Harap unggah dokumen dan file Private Key (.jwk / .pem) terlebih dahulu.");
      return;
    }

    setLoading(true);
    try {
      const buffer = await docFile.arrayBuffer();
      const result = await signDocument(buffer, docFile.name, privateKeyData, signerName);
      setSignatureResult(result);

      onInspect({
        mode: "Document Signing",
        hashHex: result.documentHash.hex,
        hashBase64: result.documentHash.base64,
        rHex: result.signature.rHex,
        sHex: result.signature.sHex,
        qxHex: base64UrlToHex(result.signerPublicKey.x),
        qyHex: base64UrlToHex(result.signerPublicKey.y),
      });
    } catch (err) {
      setError("Terjadi kesalahan saat menandatangani dokumen: " + err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleDownloadSignature = (ext) => {
    if (!signatureResult) return;
    const baseName = docFile.name.replace(/\.[^/.]+$/, "");
    const blob = new Blob([JSON.stringify(signatureResult, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${baseName}_signature.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopyJson = () => {
    if (!signatureResult) return;
    navigator.clipboard.writeText(JSON.stringify(signatureResult, null, 2));
    setCopiedJson(true);
    setTimeout(() => setCopiedJson(false), 1500);
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
      <div>
        <h3 className="text-lg font-bold text-white flex items-center gap-2 mb-1">
          <FileSignature className="w-5 h-5 text-indigo-400" />
          Penandatanganan Dokumen (Sisi Pengirim / Alice)
        </h3>
        <p className="text-sm text-slate-400">
          Menghitung hash SHA-256 dokumen di browser dan menghasilkan berkas tanda tangan terpisah (.sig / .json).
        </p>
      </div>

      {error && (
        <div className="bg-rose-950/50 border border-rose-700 text-rose-200 text-xs p-3 rounded-lg flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      <form onSubmit={handleSign} className="space-y-3.5">
        <div>
          <label className="block text-xs font-semibold text-slate-300 mb-1">
            1. Unggah Dokumen Digital (PDF, DOCX, Gambar, atau TXT)
          </label>
          <label className="flex items-center justify-between bg-slate-950 border border-dashed border-slate-700 hover:border-indigo-500 rounded-lg px-4 py-2.5 cursor-pointer transition">
            <span className="text-sm text-slate-300 truncate">
              {docFile ? `${docFile.name} (${(docFile.size / 1024).toFixed(2)} KB)` : "Pilih berkas dokumen..."}
            </span>
            <Upload className="w-4 h-4 text-indigo-400 shrink-0" />
            <input
              type="file"
              accept=".pdf,.docx,.doc,.txt,.png,.jpg,.jpeg"
              onChange={(e) => {
                setDocFile(e.target.files?.[0] || null);
                setSignatureResult(null);
              }}
              className="hidden"
            />
          </label>
        </div>

        <div>
          <label className="block text-xs font-semibold text-slate-300 mb-1">
            2. Muat Berkas Private Key (.jwk / .pem)
          </label>
          <label className="flex items-center justify-between bg-slate-950 border border-dashed border-slate-700 hover:border-rose-500 rounded-lg px-4 py-2.5 cursor-pointer transition">
            <span className="text-sm text-slate-300 truncate">
              {privateKeyData
                ? `Private Key ECDSA P-256 berhasil dimuat (${privateKeyName})`
                : "Pilih file *_private_key.jwk atau *_private_key.pem..."}
            </span>
            <Upload className="w-4 h-4 text-rose-400 shrink-0" />
            <input
              type="file"
              accept=".jwk,.json,.pem"
              onChange={handlePrivateKeyUpload}
              className="hidden"
            />
          </label>
        </div>

        <div>
          <label className="block text-xs font-semibold text-slate-300 mb-1">
            3. Identitas Penandatangan
          </label>
          <input
            type="text"
            required
            placeholder="Contoh: Alice (Divisi Keuangan)"
            value={signerName}
            onChange={(e) => setSignerName(e.target.value)}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-2 text-sm text-white focus:outline-none focus:border-indigo-500"
          />
        </div>

        <button
          type="submit"
          disabled={loading}
          className="w-full bg-indigo-600 hover:bg-indigo-500 text-white font-semibold text-sm py-2.5 rounded-lg transition cursor-pointer"
        >
          {loading ? "Menghitung SHA-256 & Menandatangani..." : "Tanda Tangani Dokumen Sekarang"}
        </button>
      </form>

      {signatureResult && (
        <div className="pt-4 border-t border-slate-800 space-y-3">
          <div className="bg-emerald-950/40 border border-emerald-700/60 rounded-lg p-3 flex items-center gap-2.5 text-emerald-300 text-xs">
            <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
            <div>
              <strong>Dokumen Berhasil Ditandatangani!</strong> Unduh berkas detached signature di bawah ini.
            </div>
          </div>

          <div className="flex flex-wrap gap-2.5">
            <button
              onClick={() => handleDownloadSignature("sig")}
              className="flex items-center gap-2 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold px-3.5 py-2 rounded-lg cursor-pointer"
            >
              <Download className="w-4 h-4" />
              Unduh Signature (.sig)
            </button>
            <button
              onClick={() => handleDownloadSignature("json")}
              className="flex items-center gap-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold px-3.5 py-2 rounded-lg border border-slate-700 cursor-pointer"
            >
              <Download className="w-4 h-4" />
              Unduh JSON (.json)
            </button>
            <button
              onClick={handleCopyJson}
              className="flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold px-3.5 py-2 rounded-lg border border-slate-700 cursor-pointer"
            >
              {copiedJson ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedJson ? "Tersalin" : "Salin JSON"}
            </button>
          </div>

          <div>
            <div className="text-xs font-semibold text-slate-400 mb-1">
              Pratinjau Berkas Tanda Tangan Terpisah:
            </div>
            <pre className="bg-slate-950 border border-slate-800 rounded-lg p-3 text-[11px] font-mono text-slate-300 max-h-36 overflow-auto">
              {JSON.stringify(signatureResult, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}