import React, { useState } from "react";
import { KeyRound, Download, Globe, Trash2, AlertTriangle, CheckCircle2 } from "lucide-react";
import { generateECDSAKeyPair } from "../crypto/cryptoEngine";

export default function KeyManagerTab({ publicDirectory, onPublishKey, onDeleteKey, onInspect }) {
  const [ownerName, setOwnerName] = useState("");
  const [generatedBundle, setGeneratedBundle] = useState(null);
  const [publishedSuccess, setPublishedSuccess] = useState(false);
  const [loading, setLoading] = useState(false);

  const handleGenerate = async (e) => {
    e.preventDefault();
    if (!ownerName.trim()) return;
    setLoading(true);
    setPublishedSuccess(false);
    try {
      const bundle = await generateECDSAKeyPair(ownerName);
      setGeneratedBundle(bundle);
      onInspect({
        mode: "Key Generation",
        hashHex: "-",
        hashBase64: "-",
        rHex: "-",
        sHex: "-",
        qxHex: bundle.coordinatesQ.xHex,
        qyHex: bundle.coordinatesQ.yHex,
      });
    } finally {
      setLoading(false);
    }
  };

  const downloadFile = (content, filename, type = "application/json") => {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadPrivateJwk = () => {
    if (!generatedBundle) return;
    const slug = generatedBundle.owner.toLowerCase().replace(/[^a-z0-9]+/g, "_");
    const payload = {
      owner: generatedBundle.owner,
      curve: generatedBundle.curve,
      createdAt: generatedBundle.createdAt,
      privateJwk: generatedBundle.privateJwk,
    };
    downloadFile(JSON.stringify(payload, null, 2), `${slug}_private_key.jwk`);
  };

  const handleDownloadPrivatePem = () => {
    if (!generatedBundle) return;
    const slug = generatedBundle.owner.toLowerCase().replace(/[^a-z0-9]+/g, "_");
    downloadFile(generatedBundle.privatePem, `${slug}_private_key.pem`, "application/x-pem-file");
  };

  const handlePublish = () => {
    if (!generatedBundle) return;
    onPublishKey({
      id: generatedBundle.id,
      owner: generatedBundle.owner,
      curve: generatedBundle.curve,
      createdAt: generatedBundle.createdAt,
      publicJwk: generatedBundle.publicJwk,
      publicPem: generatedBundle.publicPem,
      coordinatesQ: generatedBundle.coordinatesQ,
    });
    setPublishedSuccess(true);
  };

  return (
    <div className="space-y-6">
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
        <h3 className="text-lg font-bold text-white flex items-center gap-2 mb-1">
          <KeyRound className="w-5 h-5 text-indigo-400" />
          Pembangkit Pasangan Kunci ECDSA (NIST P-256)
        </h3>
        <p className="text-sm text-slate-400 mb-5">
          Kunci privat (d) dibangkitkan secara lokal di browser dan tidak pernah dikirim ke server.
        </p>

        <form onSubmit={handleGenerate} className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            required
            placeholder="Masukkan Nama Pemilik Kunci (misal: Alice / Charlie)"
            value={ownerName}
            onChange={(e) => setOwnerName(e.target.value)}
            className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500"
          />
          <button
            type="submit"
            disabled={loading}
            className="bg-indigo-600 hover:bg-indigo-500 text-white font-semibold text-sm px-5 py-2.5 rounded-lg transition cursor-pointer"
          >
            {loading ? "Memproses..." : "Generate Key Pair"}
          </button>
        </form>

        {generatedBundle && (
          <div className="mt-6 pt-6 border-t border-slate-800 space-y-4">
            <div className="bg-amber-950/40 border border-amber-700/50 rounded-lg p-3.5 flex items-start gap-3">
              <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
              <div className="text-xs text-amber-200 leading-relaxed">
                <strong>Penting:</strong> Segera unduh <strong>Private Key</strong> ke komputer Anda.
                Aplikasi tidak menyimpan kunci privat Anda setelah halaman dimuat ulang.
              </div>
            </div>

            <div className="flex flex-wrap gap-3">
              <button
                onClick={handleDownloadPrivateJwk}
                className="flex items-center gap-2 bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold px-4 py-2.5 rounded-lg transition cursor-pointer"
              >
                <Download className="w-4 h-4" />
                Unduh Private Key (.jwk)
              </button>
              <button
                onClick={handleDownloadPrivatePem}
                className="flex items-center gap-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold px-4 py-2.5 rounded-lg border border-slate-700 transition cursor-pointer"
              >
                <Download className="w-4 h-4" />
                Unduh Private Key (.pem)
              </button>
              <button
                onClick={handlePublish}
                disabled={publishedSuccess}
                className="flex items-center gap-2 bg-emerald-600 hover:bg-emerald-500 disabled:bg-emerald-800 text-white text-xs font-semibold px-4 py-2.5 rounded-lg transition cursor-pointer"
              >
                {publishedSuccess ? (
                  <>
                    <CheckCircle2 className="w-4 h-4" />
                    Tersimpan di Direktori Publik
                  </>
                ) : (
                  <>
                    <Globe className="w-4 h-4" />
                    Publikasikan Public Key ke Direktori
                  </>
                )}
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
              <div>
                <div className="text-xs font-semibold text-slate-400 mb-1">Public Key (PEM / SPKI)</div>
                <pre className="bg-slate-950 border border-slate-800 rounded-lg p-3 text-[11px] font-mono text-emerald-400 overflow-x-auto">
                  {generatedBundle.publicPem}
                </pre>
              </div>
              <div>
                <div className="text-xs font-semibold text-slate-400 mb-1">
                  Private Key (JWK Preview — Rahasia)
                </div>
                <pre className="bg-slate-950 border border-slate-800 rounded-lg p-3 text-[11px] font-mono text-rose-400 overflow-x-auto">
                  {JSON.stringify(generatedBundle.privateJwk, null, 2)}
                </pre>
              </div>
            </div>
          </div>
        )}
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
        <h4 className="text-base font-bold text-white flex items-center gap-2 mb-3">
          <Globe className="w-4 h-4 text-emerald-400" />
          Direktori Kunci Publik Terdaftar ({publicDirectory.length})
        </h4>
        {publicDirectory.length === 0 ? (
          <p className="text-xs text-slate-500">Belum ada kunci publik yang dipublikasikan.</p>
        ) : (
          <div className="space-y-2.5">
            {publicDirectory.map((item) => (
              <div
                key={item.id}
                className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 flex items-center justify-between gap-4"
              >
                <div className="min-w-0">
                  <div className="text-sm font-semibold text-white">{item.owner}</div>
                  <div className="text-xs text-slate-400 font-mono truncate">
                    Qx: {item.coordinatesQ.xHex.slice(0, 32)}...
                  </div>
                  <div className="text-[11px] text-slate-500">
                    {item.curve} • Dibuat {new Date(item.createdAt).toLocaleString("id-ID")}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    onClick={() =>
                      downloadFile(
                        JSON.stringify(
                          { owner: item.owner, curve: item.curve, publicJwk: item.publicJwk },
                          null,
                          2
                        ),
                        `${item.owner.toLowerCase().replace(/[^a-z0-9]+/g, "_")}_public_key.jwk`
                      )
                    }
                    className="text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 px-3 py-1.5 rounded-md border border-slate-700 cursor-pointer"
                  >
                    Unduh .jwk
                  </button>
                  <button
                    onClick={() => onDeleteKey(item.id)}
                    className="p-1.5 text-slate-500 hover:text-rose-400 cursor-pointer"
                    title="Hapus dari direktori"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}