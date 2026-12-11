import React, { useState } from "react";
import {
  ShieldCheck,
  ShieldX,
  Upload,
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  MinusCircle,
} from "lucide-react";
import { verifyDocument, parsePublicKeyFile } from "../crypto/cryptoEngine";

// Penjelasan rinci untuk setiap kode status dari verifyDocument().
// Judul banner tetap mengikuti teks wajib pada panduan proyek.
const STATUS_DETAIL = {
  TAMPERED: {
    label: "Skenario: Manipulasi Dokumen",
    text: "Isi dokumen berubah setelah ditandatangani. Nilai hash SHA-256 yang dihitung ulang (e′) berbeda drastis dari hash yang tercatat (avalanche effect), sehingga verifikasi ECDSA menghasilkan v ≠ r.",
  },
  OTHER_DOCUMENT: {
    label: "Skenario: Tanda Tangan Milik Dokumen Lain",
    text: "Berkas tanda tangan ini dibuat untuk dokumen lain. Nama dan hash dokumen yang tercatat di berkas tanda tangan tidak sesuai dengan dokumen yang diunggah, sehingga verifikasi ECDSA menghasilkan v ≠ r.",
  },
  WRONG_KEY: {
    label: "Skenario: Pemalsuan Identitas",
    text: "Isi dokumen cocok (utuh), tetapi pasangan tanda tangan (r, s) gagal diverifikasi dengan Kunci Publik Q yang dipilih. Dokumen tidak ditandatangani oleh pemilik kunci tersebut, atau tanda tangannya palsu.",
  },
  METADATA_TAMPERED: {
    label: "Skenario: Manipulasi Berkas Tanda Tangan",
    text: "Tanda tangan atas isi dokumen sah, tetapi metadata pada berkas tanda tangan (identitas penandatangan, timestamp, nama, atau hash dokumen yang tercatat) telah diubah setelah ditandatangani.",
  },
};

function DiagnosticCard({ title, state, okText, failText, naText }) {
  const styles = {
    ok: "bg-emerald-950/30 border-emerald-800/60 text-emerald-300",
    fail: "bg-rose-950/30 border-rose-800/60 text-rose-300",
    na: "bg-slate-900 border-slate-700 text-slate-400",
  };
  const Icon = state === "ok" ? CheckCircle2 : state === "fail" ? XCircle : MinusCircle;
  const iconColor =
    state === "ok" ? "text-emerald-400" : state === "fail" ? "text-rose-400" : "text-slate-500";

  return (
    <div className={`p-3 rounded-lg border flex items-center gap-2.5 text-xs ${styles[state]}`}>
      <Icon className={`w-4 h-4 shrink-0 ${iconColor}`} />
      <div>
        <div className="font-bold">{title}</div>
        <div className="opacity-80">
          {state === "ok" ? okText : state === "fail" ? failText : naText}
        </div>
      </div>
    </div>
  );
}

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
  const [loading, setLoading] = useState(false);

  const handleSigUpload = async (e) => {
    setError("");
    setVerifyResult(null);
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      if (!parsed.signature?.rawBase64 || !parsed.documentHash?.hex) {
        throw new Error("Format berkas tanda tangan (.sig / .json) tidak valid.");
      }
      setSigPayload(parsed);
      setSigFileName(file.name);
    } catch (err) {
      setSigPayload(null);
      setSigFileName("");
      setError(
        err instanceof SyntaxError
          ? "Berkas tanda tangan bukan JSON yang valid."
          : err.message || "Gagal membaca file tanda tangan."
      );
    } finally {
      e.target.value = "";
    }
  };

  const handlePublicKeyUpload = async (e) => {
    setError("");
    setVerifyResult(null);
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      // Mendukung .jwk/.json (hasil unduhan direktori) dan .pem (SPKI)
      const jwk = await parsePublicKeyFile(await file.text());
      setUploadedPublicJwk(jwk);
      setUploadedKeyName(file.name);
    } catch (err) {
      setUploadedPublicJwk(null);
      setUploadedKeyName("");
      setError(err.message || "Gagal membaca file Public Key.");
    } finally {
      e.target.value = "";
    }
  };

  const handleVerify = async (e) => {
    e.preventDefault();
    setError("");
    setVerifyResult(null);

    let activePublicJwk = null;
    let activeKeyOwner = "";
    if (keySourceMode === "directory") {
      const found = publicDirectory.find((item) => item.id === selectedDirectoryId);
      activePublicJwk = found?.publicJwk || null;
      activeKeyOwner = found?.owner || "";
    } else {
      activePublicJwk = uploadedPublicJwk;
      activeKeyOwner = uploadedKeyName;
    }

    if (!docFile || !sigPayload || !activePublicJwk) {
      setError("Lengkapi ketiga input: Dokumen, Berkas Tanda Tangan, dan Kunci Publik Pengirim.");
      return;
    }

    setLoading(true);
    try {
      const buffer = await docFile.arrayBuffer();
      const res = await verifyDocument(buffer, docFile.name, sigPayload, activePublicJwk);
      setVerifyResult({ ...res, keyOwner: activeKeyOwner });

      onInspect({
        mode: "Document Verification",
        hashHex: res.recalculatedHashHex,
        hashBase64: res.recalculatedHashBase64,
        rHex: res.signatureRHex,
        sHex: res.signatureSHex,
        qxHex: res.publicKeyQ.xHex,
        qyHex: res.publicKeyQ.yHex,
        // Panel inspeksi menampilkan hasil matematis ECDSA atas dokumen (v = r)
        isValid: res.documentSignatureValid,
      });
    } catch (err) {
      setError("Gagal menjalankan proses verifikasi: " + err.message);
    } finally {
      setLoading(false);
    }
  };

  const metadataState =
    verifyResult?.metadataValid === null ? "na" : verifyResult?.metadataValid ? "ok" : "fail";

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
                onClick={() => {
                  setKeySourceMode("directory");
                  setVerifyResult(null);
                }}
                className={`px-2.5 py-1 rounded cursor-pointer ${
                  keySourceMode === "directory" ? "bg-indigo-600 text-white" : "bg-slate-800 text-slate-400"
                }`}
              >
                Dari Direktori
              </button>
              <button
                type="button"
                onClick={() => {
                  setKeySourceMode("upload");
                  setVerifyResult(null);
                }}
                className={`px-2.5 py-1 rounded cursor-pointer ${
                  keySourceMode === "upload" ? "bg-indigo-600 text-white" : "bg-slate-800 text-slate-400"
                }`}
              >
                Unggah File .jwk / .pem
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
                {uploadedKeyName || "Pilih file *_public_key.jwk atau .pem..."}
              </span>
              <Upload className="w-4 h-4 text-emerald-400 shrink-0" />
              <input type="file" accept=".jwk,.json,.pem" onChange={handlePublicKeyUpload} className="hidden" />
            </label>
          )}
        </div>

        <button
          type="submit"
          disabled={loading}
          className="w-full bg-emerald-600 hover:bg-emerald-500 disabled:bg-emerald-800 text-white font-semibold text-sm py-3 rounded-lg transition cursor-pointer"
        >
          {loading ? "Memverifikasi..." : "Verifikasi Tanda Tangan Dokumen"}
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
                  <strong>{new Date(sigPayload.timestamp).toLocaleString("id-ID")}</strong>. Integritas SHA-256
                  terpenuhi dan verifikasi ECDSA menghasilkan v = r.
                </p>
                {verifyResult.metadataValid === null && (
                  <p className="text-[11px] text-amber-300 mt-2 flex items-start gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                    Berkas tanda tangan format lama (v1.0): identitas dan timestamp tidak dilindungi tanda tangan.
                  </p>
                )}
              </div>
            </div>
          ) : (
            <div className="bg-rose-950/60 border-2 border-rose-500 rounded-xl p-5 flex items-start gap-4">
              <ShieldX className="w-10 h-10 text-rose-400 shrink-0" />
              <div>
                <h4 className="text-base font-extrabold text-rose-300 tracking-wide">
                  TIDAK VALID: Dokumen Telah Dimodifikasi / Tanda Tangan Palsu
                </h4>
                <div className="text-[11px] font-bold uppercase tracking-wider text-rose-200 mt-1.5">
                  {STATUS_DETAIL[verifyResult.status].label}
                </div>
                <p className="text-xs text-rose-200/90 mt-1 leading-relaxed">
                  {STATUS_DETAIL[verifyResult.status].text}
                </p>
              </div>
            </div>
          )}

          {/* Ringkasan diagnostik: tiga pemeriksaan kriptografi */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <DiagnosticCard
              title="1. Integritas SHA-256"
              state={verifyResult.hashMatches ? "ok" : "fail"}
              okText="Utuh (Hash Identik)"
              failText="Hash Berubah"
            />
            <DiagnosticCard
              title="2. ECDSA (v = r)"
              state={verifyResult.documentSignatureValid ? "ok" : "fail"}
              okText="(r, s) Sah untuk Kunci Q"
              failText="Gagal untuk Kunci Q"
            />
            <DiagnosticCard
              title="3. Integritas Metadata"
              state={metadataState}
              okText="Identitas & Waktu Utuh"
              failText={
                verifyResult.documentSignatureValid ? "Metadata Diubah" : "Tidak Sah untuk Kunci Q"
              }
              naText="Tidak Ada (Format v1.0)"
            />
          </div>

          {!verifyResult.keyMatchesDeclared && (
            <div className="bg-amber-950/40 border border-amber-700/50 rounded-lg p-3 flex items-start gap-2.5 text-xs text-amber-200">
              <AlertTriangle className="w-4 h-4 shrink-0 text-amber-400 mt-0.5" />
              <span>
                Kunci Publik yang dipilih{verifyResult.keyOwner ? ` (${verifyResult.keyOwner})` : ""} berbeda
                dengan kunci penandatangan yang tercantum di berkas tanda tangan
                {sigPayload?.signer ? ` (${sigPayload.signer})` : ""}.
              </span>
            </div>
          )}

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="text-xs font-bold text-slate-300 uppercase tracking-wider">
              Perbandingan Dokumen & Nilai Hash SHA-256
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <div className="text-[11px] text-slate-400">Nama Dokumen Tercatat di Berkas Tanda Tangan:</div>
                <div className="font-mono text-xs text-slate-200 break-all">
                  {verifyResult.recordedDocumentName}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-400">Nama Dokumen yang Diunggah:</div>
                <div
                  className={`font-mono text-xs break-all ${
                    verifyResult.documentNameMatches ? "text-emerald-400" : "text-amber-400 font-semibold"
                  }`}
                >
                  {verifyResult.uploadedDocumentName}
                </div>
              </div>
            </div>
            <div>
              <div className="text-[11px] text-slate-400">Hash Tercatat di Berkas Tanda Tangan (e):</div>
              <div className="font-mono text-xs text-slate-200 break-all">{verifyResult.originalHashHex}</div>
            </div>
            <div>
              <div className="text-[11px] text-slate-400">Hash Dihitung Ulang dari Dokumen yang Diunggah (e′):</div>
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