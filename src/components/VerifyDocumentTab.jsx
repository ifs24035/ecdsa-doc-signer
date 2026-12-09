import React, { useState } from "react";
import { ShieldCheck, ShieldX, Upload, AlertCircle, CheckCircle2, XCircle } from "lucide-react";
import { verifyDocument } from "../crypto/cryptoEngine";

export default function VerifyDocumentTab({ publicDirectory, onInspect }) {
  const [docFile, setDocFile] = useState(null);
  const [sigPayload, setSigPayload] = useState(null);
  const [sigFileName, setSigFileName] = useState("");
  const [keySourceMode, setKeySourceMode] = useState("directory");
  const [selectedDirectoryId, setSelectedDirectoryId] = useState("");
  const [uploadedPublicJwk, setUploadedPublicJwk] = useState(null);
  const [uploadedKeyName, setUploadedKeyName] = useState("");
  const [verifyResult, setVerifyResult] = useState(null);
  const [error, setError] = useState("");

  const handleSigUpload = async (e) => {
    setError("");
    setVerifyResult(null);
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      if (!parsed.signature?.rawBase64 || !parsed.documentHash?.hex) {
        throw new Error("Format berkas tanda tangan (.sig / .json) tidak valid.");
      }
      setSigPayload(parsed);
      setSigFileName(file.name);
    } catch (err) {
      setSigPayload(null);
      setError(err.message || "Gagal membaca file tanda tangan.");
    }
  };

  const handlePublicKeyUpload = async (e) => {
    setError("");
    setVerifyResult(null);
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const jwk = parsed.publicJwk || parsed.signerPublicKey || parsed;
      if (!jwk.x || !jwk.y || jwk.crv !== "P-256") {
        throw new Error("Berkas bukan Public Key ECDSA P-256 yang valid.");
      }
      setUploadedPublicJwk(jwk);
      setUploadedKeyName(file.name);
    } catch (err) {
      setUploadedPublicJwk(null);
      setError(err.message || "Gagal membaca file Public Key.");
    }
  };

  const handleVerify = async (e) => {
    e.preventDefault();
    setError("");
    setVerifyResult(null);

    let activePublicJwk = null;
    if (keySourceMode === "directory") {
      const found = publicDirectory.find((item) => item.id === selectedDirectoryId);
      activePublicJwk = found?.publicJwk || null;
    } else {
      activePublicJwk = uploadedPublicJwk;
    }

    if (!docFile || !sigPayload || !activePublicJwk) {
      setError("Lengkapi ketiga input: Dokumen, Berkas Tanda Tangan, dan Kunci Publik Pengirim.");
      return;
    }

    try {
      const buffer = await docFile.arrayBuffer();
      const res = await verifyDocument(buffer, sigPayload, activePublicJwk);
      setVerifyResult(res);

      onInspect({
        mode: "Document Verification",
        hashHex: res.recalculatedHashHex,
        hashBase64: res.recalculatedHashBase64,
        rHex: res.signatureRHex,
        sHex: res.signatureSHex,
        qxHex: res.publicKeyQ.xHex,
        qyHex: res.publicKeyQ.yHex,
        isValid: res.isValid,
      });
    } catch (err) {
      setError("Gagal menjalankan proses verifikasi: " + err.message);
    }
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5">
      <div>
        <h3 className="text-lg font-bold text-white flex items-center gap-2 mb-1">
          <ShieldCheck className="w-5 h-5 text-emerald-400" />
          Verifikasi Keaslian Dokumen (Sisi Penerima / Bob)
        </h3>
        <p className="text-sm text-slate-400">
          Memvalidasi integritas dokumen (SHA-256) dan keabsahan tanda tangan ECDSA menggunakan Kunci Publik pengirim (Q).
        </p>
      </div>

      {error && (
        <div className="bg-rose-950/50 border border-rose-700 text-rose-200 text-xs p-3.5 rounded-lg flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      <form onSubmit={handleVerify} className="space-y-4">
        <div>
          <label className="block text-xs font-semibold text-slate-300 mb-1.5">
            1. Unggah Dokumen yang Diterima
          </label>
          <label className="flex items-center justify-between bg-slate-950 border border-dashed border-slate-700 hover:border-indigo-500 rounded-lg px-4 py-3 cursor-pointer">
            <span className="text-sm text-slate-300 truncate">
              {docFile ? `${docFile.name} (${(docFile.size / 1024).toFixed(2)} KB)` : "Pilih dokumen target..."}
            </span>
            <Upload className="w-4 h-4 text-indigo-400 shrink-0" />
            <input
              type="file"
              onChange={(e) => {
                setDocFile(e.target.files?.[0] || null);
                setVerifyResult(null);
              }}
              className="hidden"
            />
          </label>
        </div>

        <div>
          <label className="block text-xs font-semibold text-slate-300 mb-1.5">
            2. Unggah Berkas Tanda Tangan (.sig / .json)
          </label>
          <label className="flex items-center justify-between bg-slate-950 border border-dashed border-slate-700 hover:border-indigo-500 rounded-lg px-4 py-3 cursor-pointer">
            <span className="text-sm text-slate-300 truncate">
              {sigFileName || "Pilih file *_signature.sig atau .json..."}
            </span>
            <Upload className="w-4 h-4 text-indigo-400 shrink-0" />
            <input type="file" accept=".sig,.json" onChange={handleSigUpload} className="hidden" />
          </label>
        </div>

        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <label className="text-xs font-semibold text-slate-300">
              3. Pilih / Unggah Kunci Publik Pengirim (Q)
            </label>
            <div className="flex gap-2 text-xs">
              <button
                type="button"
                onClick={() => setKeySourceMode("directory")}
                className={`px-2.5 py-1 rounded cursor-pointer ${
                  keySourceMode === "directory"
                    ? "bg-indigo-600 text-white"
                    : "bg-slate-800 text-slate-400"
                }`}
              >
                Dari Direktori
              </button>
              <button
                type="button"
                onClick={() => setKeySourceMode("upload")}
                className={`px-2.5 py-1 rounded cursor-pointer ${
                  keySourceMode === "upload"
                    ? "bg-indigo-600 text-white"
                    : "bg-slate-800 text-slate-400"
                }`}
              >
                Unggah File .jwk
              </button>
            </div>
          </div>

          {keySourceMode === "directory" ? (
            <select
              value={selectedDirectoryId}
              onChange={(e) => {
                setSelectedDirectoryId(e.target.value);
                setVerifyResult(null);
              }}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500"
            >
              <option value="">-- Pilih Pemilik Kunci Publik dari Direktori --</option>
              {publicDirectory.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.owner} ({item.curve})
                </option>
              ))}
            </select>
          ) : (
            <label className="flex items-center justify-between bg-slate-950 border border-dashed border-slate-700 hover:border-emerald-500 rounded-lg px-4 py-3 cursor-pointer">
              <span className="text-sm text-slate-300 truncate">
                {uploadedKeyName || "Pilih file *_public_key.jwk..."}
              </span>
              <Upload className="w-4 h-4 text-emerald-400 shrink-0" />
              <input type="file" accept=".jwk,.json" onChange={handlePublicKeyUpload} className="hidden" />
            </label>
          )}
        </div>

        <button
          type="submit"
          className="w-full bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-sm py-3 rounded-lg transition cursor-pointer"
        >
          Verifikasi Tanda Tangan Dokumen
        </button>
      </form>

      {verifyResult && (
        <div className="pt-5 border-t border-slate-800 space-y-4">
          {verifyResult.isValid ? (
            <div className="bg-emerald-950/60 border-2 border-emerald-500 rounded-xl p-5 flex items-start gap-4">
              <ShieldCheck className="w-10 h-10 text-emerald-400 shrink-0" />
              <div>
                <h4 className="text-base font-extrabold text-emerald-300 tracking-wide">
                  VALID: Dokumen Asli & Utuh
                </h4>
                <p className="text-xs text-emerald-200/90 mt-1 leading-relaxed">
                  Ditandatangani secara sah oleh <strong>{sigPayload.signer}</strong> pada{" "}
                  <strong>{new Date(sigPayload.timestamp).toLocaleString("id-ID")}</strong>. Integritas SHA-256 dan verifikasi kurva ECDSA terpenuhi.
                </p>
              </div>
            </div>
          ) : (
            <div className="bg-rose-950/60 border-2 border-rose-500 rounded-xl p-5 flex items-start gap-4">
              <ShieldX className="w-10 h-10 text-rose-400 shrink-0" />
              <div>
                <h4 className="text-base font-extrabold text-rose-300 tracking-wide">
                  TIDAK VALID: Dokumen Telah Dimodifikasi / Tanda Tangan Palsu
                </h4>
                <p className="text-xs text-rose-200/90 mt-1 leading-relaxed">
                  {!verifyResult.hashMatches
                    ? "Terdeteksi perubahan isi dokumen (Avalanche Effect pada SHA-256). Hash dokumen tidak cocok dengan berkas tanda tangan!"
                    : "Isi dokumen cocok (utuh), tetapi tanda tangan digital gagal diverifikasi terhadap Kunci Publik yang dipilih (indikasi pemalsuan identitas)."}
                </p>
              </div>
            </div>
          )}

          {/* Ringkasan Diagnostik 2 Pilar Kriptografi */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div
              className={`p-3 rounded-lg border flex items-center gap-2.5 text-xs ${
                verifyResult.hashMatches
                  ? "bg-emerald-950/30 border-emerald-800/60 text-emerald-300"
                  : "bg-rose-950/30 border-rose-800/60 text-rose-300"
              }`}
            >
              {verifyResult.hashMatches ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              ) : (
                <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
              )}
              <div>
                <div className="font-bold">1. Integritas Data (SHA-256)</div>
                <div className="opacity-80">
                  {verifyResult.hashMatches ? "Utuh (Hash Identik)" : "Berubah (Avalanche Effect)"}
                </div>
              </div>
            </div>

            <div
              className={`p-3 rounded-lg border flex items-center gap-2.5 text-xs ${
                verifyResult.isValid
                  ? "bg-emerald-950/30 border-emerald-800/60 text-emerald-300"
                  : "bg-rose-950/30 border-rose-800/60 text-rose-300"
              }`}
            >
              {verifyResult.isValid ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              ) : (
                <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
              )}
              <div>
                <div className="font-bold">2. Autentikasi ECDSA (v ≡ r)</div>
                <div className="opacity-80">
                  {verifyResult.isValid ? "Terverifikasi Sah" : "Tidak Cocok dengan Kunci Q"}
                </div>
              </div>
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="text-xs font-bold text-slate-300 uppercase tracking-wider">
              Perbandingan Nilai Hash SHA-256
            </div>
            <div>
              <div className="text-[11px] text-slate-400">Hash Tercatat di Berkas Tanda Tangan:</div>
              <div className="font-mono text-xs text-slate-200 break-all">
                {verifyResult.originalHashHex}
              </div>
            </div>
            <div>
              <div className="text-[11px] text-slate-400">
                Hash Dihitung Ulang dari Dokumen yang Diunggah:
              </div>
              <div
                className={`font-mono text-xs break-all ${
                  verifyResult.hashMatches ? "text-emerald-400" : "text-rose-400 font-semibold"
                }`}
              >
                {verifyResult.recalculatedHashHex}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}