/**
 * The complete IPC surface between the webview and Rust.
 *
 * Everything here except `revealSecret` deals in key *names* and metadata.
 * `copySecret` deliberately returns nothing useful: the value is written to the
 * clipboard on the Rust side so it never enters this process's heap.
 */
import { invoke } from "@tauri-apps/api/core";

export interface StrayEnv {
  file: string;
  gitignored: boolean;
}

export interface VaultSummary {
  project: string;
  name: string;
  vaultId: string | null;
  keyCount: number;
  unlocked: boolean;
  secondsRemaining: number | null;
  strayEnv: StrayEnv | null;
  error: string | null;
}

export interface KeyRow {
  name: string;
  createdAt: string;
  updatedAt: string;
  version: number;
}

export interface AppStatus {
  unlockedCount: number;
  ttlSeconds: number;
}

export interface ImportReport {
  total: number;
  added: number;
  replaced: number;
  skipped: number;
  conflicts: string[];
}

export const api = {
  appStatus: () => invoke<AppStatus>("app_status"),
  listVaults: () => invoke<VaultSummary[]>("list_vaults"),
  addVault: (path: string) => invoke<void>("add_vault", { path }),
  forgetVault: (project: string) => invoke<void>("forget_vault", { project }),

  unlock: (project: string, passphrase: string) =>
    invoke<void>("unlock", { project, passphrase }),
  lock: (project: string) => invoke<void>("lock", { project }),
  lockAll: () => invoke<void>("lock_all"),

  listKeys: (project: string) => invoke<KeyRow[]>("list_keys", { project }),

  /** The one call that returns a plaintext value. Use it per key, on an
   *  explicit user action, and clear the result from state promptly. */
  revealSecret: (project: string, key: string) =>
    invoke<string>("reveal_secret", { project, key }),

  /** Returns the number of seconds until the clipboard is auto-cleared. */
  copySecret: (project: string, key: string) =>
    invoke<number>("copy_secret", { project, key }),

  setSecret: (project: string, key: string, value: string) =>
    invoke<void>("set_secret", { project, key, value }),
  deleteSecret: (project: string, key: string) =>
    invoke<void>("delete_secret", { project, key }),

  importDotenv: (project: string, file: string, overwrite: boolean) =>
    invoke<ImportReport>("import_dotenv", { project, file, overwrite }),
};

export function errorText(e: unknown): string {
  if (typeof e === "string") return e;
  if (e instanceof Error) return e.message;
  return String(e);
}
