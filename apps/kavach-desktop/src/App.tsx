import { useCallback, useEffect, useRef, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  api,
  errorText,
  type ImportReport,
  type KeyRow,
  type VaultSummary,
} from "./api";

/** How long a revealed value stays on screen before it hides itself again. */
const REVEAL_TIMEOUT_MS = 15_000;

export default function App() {
  const [vaults, setVaults] = useState<VaultSummary[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [keys, setKeys] = useState<KeyRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const current = vaults.find((v) => v.project === selected) ?? null;

  const refreshVaults = useCallback(async () => {
    try {
      const list = await api.listVaults();
      setVaults(list);
      setSelected((prev) => {
        if (prev && list.some((v) => v.project === prev)) return prev;
        return list[0]?.project ?? null;
      });
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  useEffect(() => {
    void refreshVaults();
    // Poll so the idle countdown and lock state stay honest without the user
    // having to click anything.
    const t = setInterval(() => void refreshVaults(), 5_000);
    return () => clearInterval(t);
  }, [refreshVaults]);

  const loadKeys = useCallback(async (project: string) => {
    try {
      setKeys(await api.listKeys(project));
      setError(null);
    } catch {
      // Locked, or the session expired. Not an error worth shouting about.
      setKeys(null);
    }
  }, []);

  useEffect(() => {
    if (current?.unlocked && selected) void loadKeys(selected);
    else setKeys(null);
  }, [current?.unlocked, selected, loadKeys]);

  async function addVault() {
    const picked = await open({ directory: true, multiple: false });
    if (typeof picked !== "string") return;
    try {
      await api.addVault(picked);
      setError(null);
      await refreshVaults();
    } catch (e) {
      setError(errorText(e));
    }
  }

  async function withBusy(fn: () => Promise<void>) {
    setBusy(true);
    try {
      await fn();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <span className="mark" aria-hidden="true">
            ◈
          </span>
          <span>Kavach</span>
        </div>
        <div className="topbar-actions">
          <span className="muted">
            {vaults.filter((v) => v.unlocked).length} of {vaults.length} unlocked
          </span>
          <button
            onClick={() =>
              withBusy(async () => {
                await api.lockAll();
                setKeys(null);
                await refreshVaults();
              })
            }
            disabled={busy || !vaults.some((v) => v.unlocked)}
          >
            Lock all
          </button>
        </div>
      </header>

      <div className="body">
        <aside className="sidebar">
          <div className="sidebar-head">
            <h2>Projects</h2>
            <button className="ghost" onClick={addVault} title="Add a project that already has a vault">
              +
            </button>
          </div>

          {vaults.length === 0 && (
            <p className="empty">
              No projects yet. Run <code>kavach init</code> in a project, then add
              it here.
            </p>
          )}

          <ul className="vault-list">
            {vaults.map((v) => (
              <li key={v.project}>
                <button
                  className={`vault-item ${v.project === selected ? "active" : ""}`}
                  onClick={() => setSelected(v.project)}
                >
                  <span className={`dot ${v.unlocked ? "open" : "shut"}`} />
                  <span className="vault-name">{v.name}</span>
                  <span className="muted small">{v.keyCount}</span>
                </button>
              </li>
            ))}
          </ul>
        </aside>

        <main className="main">
          {error && <div className="banner error">{error}</div>}
          {notice && <div className="banner notice">{notice}</div>}

          {!current && <p className="empty">Select a project.</p>}

          {current && (
            <>
              <div className="main-head">
                <div>
                  <h1>{current.name}</h1>
                  <p className="muted small mono">{current.project}</p>
                </div>
                {current.unlocked && (
                  <div className="head-actions">
                    <span className="muted small">
                      locks in {formatSeconds(current.secondsRemaining)}
                    </span>
                    <button
                      onClick={() =>
                        withBusy(async () => {
                          await api.lock(current.project);
                          setKeys(null);
                          await refreshVaults();
                        })
                      }
                    >
                      Lock
                    </button>
                  </div>
                )}
              </div>

              {current.error && <div className="banner error">{current.error}</div>}

              {current.strayEnv && (
                <div className="banner warn">
                  <strong>Plaintext .env found.</strong>{" "}
                  <code>{current.strayEnv.file}</code> is still on disk
                  {current.strayEnv.gitignored
                    ? ", and is gitignored."
                    : " and is NOT gitignored — it can be committed by accident."}{" "}
                  Import it below, then delete it.
                </div>
              )}

              {!current.unlocked ? (
                <UnlockForm
                  project={current.project}
                  onUnlocked={async () => {
                    setError(null);
                    await refreshVaults();
                  }}
                />
              ) : (
                <VaultPanel
                  project={current.project}
                  keys={keys}
                  strayEnvFile={current.strayEnv?.file ?? null}
                  onChanged={async () => {
                    await loadKeys(current.project);
                    await refreshVaults();
                  }}
                  onNotice={(m) => {
                    setNotice(m);
                    setTimeout(() => setNotice(null), 4000);
                  }}
                  onError={setError}
                />
              )}
            </>
          )}
        </main>
      </div>

      <footer className="footnote">
        Values stay in the Rust process. This window only ever receives key names,
        except when you explicitly reveal one.
      </footer>
    </div>
  );
}

function UnlockForm({
  project,
  onUnlocked,
}: {
  project: string;
  onUnlocked: () => Promise<void>;
}) {
  const [passphrase, setPassphrase] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      await api.unlock(project, passphrase);
      setPassphrase(""); // drop it from component state immediately
      await onUnlocked();
    } catch (e2) {
      setErr(errorText(e2));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="card unlock" onSubmit={submit}>
      <h3>This vault is locked</h3>
      <input
        type="password"
        placeholder="Passphrase"
        value={passphrase}
        onChange={(e) => setPassphrase(e.target.value)}
        autoFocus
        autoComplete="off"
      />
      <button type="submit" disabled={busy || passphrase.length === 0}>
        {busy ? "Deriving key…" : "Unlock"}
      </button>
      {err && <p className="error-text">{err}</p>}
      <p className="muted small">
        Unlocking runs Argon2id, which takes a moment by design.
      </p>
    </form>
  );
}

function VaultPanel({
  project,
  keys,
  strayEnvFile,
  onChanged,
  onNotice,
  onError,
}: {
  project: string;
  keys: KeyRow[] | null;
  strayEnvFile: string | null;
  onChanged: () => Promise<void>;
  onNotice: (m: string) => void;
  onError: (m: string | null) => void;
}) {
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const timers = useRef<Record<string, number>>({});
  const [newKey, setNewKey] = useState("");
  const [newValue, setNewValue] = useState("");
  const [report, setReport] = useState<ImportReport | null>(null);

  // Never leave a revealed value behind when this panel goes away.
  useEffect(() => {
    const t = timers.current;
    return () => {
      Object.values(t).forEach(clearTimeout);
      setRevealed({});
    };
  }, [project]);

  function hide(key: string) {
    setRevealed((r) => {
      const { [key]: _drop, ...rest } = r;
      return rest;
    });
    clearTimeout(timers.current[key]);
    delete timers.current[key];
  }

  async function reveal(key: string) {
    if (revealed[key] !== undefined) {
      hide(key);
      return;
    }
    try {
      const value = await api.revealSecret(project, key);
      setRevealed((r) => ({ ...r, [key]: value }));
      timers.current[key] = window.setTimeout(
        () => hide(key),
        REVEAL_TIMEOUT_MS,
      );
    } catch (e) {
      onError(errorText(e));
    }
  }

  async function copy(key: string) {
    try {
      const secs = await api.copySecret(project, key);
      onNotice(`Copied ${key}. The clipboard clears in ${secs}s.`);
    } catch (e) {
      onError(errorText(e));
    }
  }

  async function addSecret(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.setSecret(project, newKey.trim(), newValue);
      setNewKey("");
      setNewValue("");
      onError(null);
      await onChanged();
    } catch (e2) {
      onError(errorText(e2));
    }
  }

  async function importEnv(overwrite: boolean) {
    const file =
      strayEnvFile ??
      (await open({ multiple: false, filters: [{ name: "env", extensions: ["env", ""] }] }));
    if (typeof file !== "string") return;
    try {
      const r = await api.importDotenv(project, file, overwrite);
      setReport(r);
      onError(null);
      await onChanged();
    } catch (e) {
      onError(errorText(e));
    }
  }

  return (
    <>
      <form className="card add-row" onSubmit={addSecret}>
        <input
          placeholder="KEY_NAME"
          value={newKey}
          onChange={(e) => setNewKey(e.target.value.toUpperCase())}
          className="mono"
        />
        <input
          type="password"
          placeholder="value"
          value={newValue}
          onChange={(e) => setNewValue(e.target.value)}
          autoComplete="off"
        />
        <button type="submit" disabled={newKey.trim() === ""}>
          Save
        </button>
        <button type="button" className="ghost" onClick={() => void importEnv(false)}>
          Import .env
        </button>
      </form>

      {report && (
        <div className="banner notice">
          Imported {report.total}: {report.added} added, {report.replaced}{" "}
          replaced, {report.skipped} skipped.
          {report.conflicts.length > 0 && (
            <>
              {" "}
              Already present: <code>{report.conflicts.join(", ")}</code>.{" "}
              <button className="link" onClick={() => void importEnv(true)}>
                Overwrite them
              </button>
            </>
          )}
        </div>
      )}

      {keys === null && <p className="empty">Loading…</p>}
      {keys?.length === 0 && (
        <p className="empty">No secrets yet. Add one above.</p>
      )}

      {keys && keys.length > 0 && (
        <table className="keys">
          <thead>
            <tr>
              <th>Key</th>
              <th>Value</th>
              <th>Updated</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {keys.map((k) => (
              <tr key={k.name}>
                <td className="mono">{k.name}</td>
                <td className="mono value">
                  {revealed[k.name] !== undefined ? (
                    <span className="revealed">{revealed[k.name]}</span>
                  ) : (
                    <span className="muted">••••••••</span>
                  )}
                </td>
                <td className="muted small">{formatDate(k.updatedAt)}</td>
                <td className="row-actions">
                  <button className="ghost" onClick={() => void reveal(k.name)}>
                    {revealed[k.name] !== undefined ? "Hide" : "Reveal"}
                  </button>
                  <button className="ghost" onClick={() => void copy(k.name)}>
                    Copy
                  </button>
                  <button
                    className="ghost danger"
                    onClick={async () => {
                      if (!confirm(`Delete ${k.name}? This cannot be undone.`))
                        return;
                      try {
                        await api.deleteSecret(project, k.name);
                        await onChanged();
                      } catch (e) {
                        onError(errorText(e));
                      }
                    }}
                  >
                    Delete
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

function formatSeconds(s: number | null): string {
  if (s === null) return "—";
  const m = Math.floor(s / 60);
  return m > 0 ? `${m}m` : `${s}s`;
}

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}
