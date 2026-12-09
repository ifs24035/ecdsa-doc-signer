import React, { useState } from "react";
import { Cpu, Copy, Check, ShieldCheck, ShieldAlert } from "lucide-react";

function CopyField({ label, value, subLabel }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    if (!value || value === "-") return;
    navigator.clipboard.writeText(value);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3">
      <div className="flex items-center justify-between mb-1">
        <span className="text-xs font-semibold text-indigo-400">
          {label} {subLabel && <span className="text-slate-500 font-normal">({subLabel})</span>}
        </span>
        {value && value !== "-" && (
          <button
            onClick={handleCopy}
            className="text-xs text-slate-400 hover:text-white flex items-center gap-1"
            title="Salin nilai"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? "Tersalin" : "Salin"}
          </button>
        )}
      </div>
      <div className="font-mono text-xs text-slate-200 break-all leading-relaxed">
        {value || <span className="text-slate-600 italic">Menunggu operasi kriptografi...</span>}
      </div>
    </div>
  );
}

export default function CryptoInspector({ inspectorData }) {
  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-xl sticky top-6">
      <div className="flex items-center justify-between border-b border-slate-800 pb-3 mb-4">
        <div className="flex items-center gap-2">
          <Cpu className="w-5 h-5 text-indigo-400" />
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider">
              Panel Inspeksi Kriptografi
            </h2>
            <p className="text-xs text-slate-400">Parameter Mentah Kurva NIST P-256 & SHA-256</p>
          </div>
        </div>
        {inspectorData?.mode && (
          <span className="text-[11px] px-2.5 py-1 rounded-full bg-indigo-500/20 text-indigo-300 border border-indigo-500/30 font-medium">
            {inspectorData.mode}
          </span>
        )}
      </div>

      <div className="space-y-3">
        <CopyField
          label="Message Digest (SHA-256)"
          subLabel="256-bit Hex"
          value={inspectorData?.hashHex}
        />
        <CopyField
          label="Message Digest (SHA-256)"
          subLabel="Base64"
          value={inspectorData?.hashBase64}
        />
        <div className="grid grid-cols-1 gap-3 pt-1">
          <CopyField
            label="Komponen Tanda Tangan (r)"
            subLabel="32-byte Hex"
            value={inspectorData?.rHex}
          />
          <CopyField
            label="Komponen Tanda Tangan (s)"
            subLabel="32-byte Hex"
            value={inspectorData?.sHex}
          />
        </div>
        <div className="pt-1 space-y-3">
          <CopyField
            label="Kunci Publik Q — Koordinat X"
            subLabel="Kurva P-256"
            value={inspectorData?.qxHex}
          />
          <CopyField
            label="Kunci Publik Q — Koordinat Y"
            subLabel="Kurva P-256"
            value={inspectorData?.qyHex}
          />
        </div>

        {typeof inspectorData?.isValid === "boolean" && (
          <div
            className={`mt-3 p-3 rounded-lg border flex items-center gap-2.5 text-xs ${
              inspectorData.isValid
                ? "bg-emerald-950/50 border-emerald-700/60 text-emerald-300"
                : "bg-rose-950/50 border-rose-700/60 text-rose-300"
            }`}
          >
            {inspectorData.isValid ? (
              <>
                <ShieldCheck className="w-5 h-5 shrink-0 text-emerald-400" />
                <div>
                  <div className="font-bold">Validasi Kurva Berhasil (v ≡ r mod n)</div>
                  <div className="text-emerald-400/80">
                    Rekonstruksi titik kurva menggunakan Q dan hash (e) cocok dengan komponen r.
                  </div>
                </div>
              </>
            ) : (
              <>
                <ShieldAlert className="w-5 h-5 shrink-0 text-rose-400" />
                <div>
                  <div className="font-bold">Validasi Kurva Gagal (v ≠ r)</div>
                  <div className="text-rose-400/80">
                    Nilai hash dokumen berubah atau kunci publik Q tidak sesuai dengan penandatangan.
                  </div>
                </div>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}