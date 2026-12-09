import React, { useState, useEffect } from "react";
import { KeyRound, FileSignature, ShieldCheck, Lock } from "lucide-react";
import KeyManagerTab from "./components/KeyManagerTab";
import SignDocumentTab from "./components/SignDocumentTab";
import VerifyDocumentTab from "./components/VerifyDocumentTab";
import CryptoInspector from "./components/CryptoInspector";

const STORAGE_KEY = "ecdsa_public_key_directory_v1";

export default function App() {
  const [activeTab, setActiveTab] = useState("keys");
  const [publicDirectory, setPublicDirectory] = useState(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      return saved ? JSON.parse(saved) : [];
    } catch {
      return [];
    }
  });
  const [inspectorData, setInspectorData] = useState(null);

  useEffect(() => {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(publicDirectory));
  }, [publicDirectory]);

  const handlePublishKey = (keyRecord) => {
    setPublicDirectory((prev) => [keyRecord, ...prev]);
  };

  const handleDeleteKey = (id) => {
    setPublicDirectory((prev) => prev.filter((item) => item.id !== id));
  };

  const tabs = [
    { id: "keys", label: "1. Manajemen Kunci", icon: KeyRound },
    { id: "sign", label: "2. Tanda Tangani (Alice)", icon: FileSignature },
    { id: "verify", label: "3. Verifikasi (Bob)", icon: ShieldCheck },
  ];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-indigo-600/20 border border-indigo-500/40 rounded-xl">
              <Lock className="w-6 h-6 text-indigo-400" />
            </div>
            <div>
              <h1 className="text-lg font-bold text-white">
                Sistem Tanda Tangan Digital Dokumen
              </h1>
              <p className="text-xs text-slate-400">
                Implementasi SHA-256 & ECDSA (NIST P-256 / secp256r1) Client-Side Web Crypto API
              </p>
            </div>
          </div>
          <div className="text-xs text-slate-400 bg-slate-950 border border-slate-800 px-3 py-1.5 rounded-lg">
            Autentikasi • Integritas Data • Nirsangkal (Non-Repudiation)
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 py-8">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-7 space-y-5">
            <div className="grid grid-cols-3 gap-2 bg-slate-900 p-1.5 rounded-xl border border-slate-800">
              {tabs.map((tab) => {
                const Icon = tab.icon;
                const active = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    onClick={() => setActiveTab(tab.id)}
                    className={`flex items-center justify-center gap-2 py-2.5 px-3 rounded-lg text-xs sm:text-sm font-semibold transition cursor-pointer ${
                      active
                        ? "bg-indigo-600 text-white shadow"
                        : "text-slate-400 hover:text-white hover:bg-slate-800/60"
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span className="truncate">{tab.label}</span>
                  </button>
                );
              })}
            </div>

            {activeTab === "keys" && (
              <KeyManagerTab
                publicDirectory={publicDirectory}
                onPublishKey={handlePublishKey}
                onDeleteKey={handleDeleteKey}
                onInspect={setInspectorData}
              />
            )}
            {activeTab === "sign" && <SignDocumentTab onInspect={setInspectorData} />}
            {activeTab === "verify" && (
              <VerifyDocumentTab
                publicDirectory={publicDirectory}
                onInspect={setInspectorData}
              />
            )}
          </div>

          <div className="lg:col-span-5">
            <CryptoInspector inspectorData={inspectorData} />
          </div>
        </div>
      </main>
    </div>
  );
}