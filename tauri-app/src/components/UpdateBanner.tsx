import { useState, useEffect, useRef } from "react";
import { listen } from "../lib/ipc/event";
import { invoke } from "../lib/ipc/core";
import type { UpdateInfo } from "../types";

const RELEASES_FALLBACK = "https://github.com/SepJs/aegis-guard/releases";

function isSafeGithubHref(raw?: string): boolean {
  if (!raw) return false;
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:") return false;
    const h = u.hostname.toLowerCase();
    return (
      h === "github.com" ||
      h === "objects.githubusercontent.com" ||
      h === "release-assets.githubusercontent.com"
    );
  } catch {
    return false;
  }
}

export default function UpdateBanner() {
  const [info, setInfo] = useState<UpdateInfo | null>(null);
  const [checking, setChecking] = useState(false);
  const [reloadingFeeds, setReloadingFeeds] = useState(false);
  const [feedMessage, setFeedMessage] = useState<string | null>(null);
  const [dismissed, setDismissed] = useState(true);
  const [autoUpdate, setAutoUpdate] = useState(true);
  const notifiedVersionRef = useRef<string | null>(null);

  const [verifying, setVerifying] = useState(false);

  useEffect(() => {
    const unsubAvail = listen<UpdateInfo>("update-available", (ev) => {
      const payload = ev.payload;
      if (!payload) return;
      setInfo(payload);
      if (payload.auto_update_enabled !== undefined) {
        setAutoUpdate(payload.auto_update_enabled);
      }
      if (
        payload.update_available &&
        payload.source !== "offline" &&
        notifiedVersionRef.current !== payload.latest_version
      ) {
        notifiedVersionRef.current = payload.latest_version;
        setDismissed(false);
      }
    });

    const unsubSettings = listen<any>("settings-updated", (ev) => {
      if (ev.payload && ev.payload.auto_update_enabled !== undefined) {
        setAutoUpdate(Boolean(ev.payload.auto_update_enabled));
      }
    });

    const unsubState = listen<any>("update-state", (ev) => {
      if (!ev.payload) return;
      if (ev.payload.auto_update_enabled !== undefined) {
        setAutoUpdate(Boolean(ev.payload.auto_update_enabled));
      }
      setInfo((prev) =>
        prev
          ? {
              ...prev,
              phase: ev.payload.phase || prev.phase,
              install_plan: ev.payload.install_plan ?? prev.install_plan,
            }
          : prev
      );
    });

    invoke<UpdateInfo>("check_update", { force: false })
      .then((r) => {
        if (!r) return;
        setInfo(r);
        if (r.auto_update_enabled !== undefined) setAutoUpdate(r.auto_update_enabled);
        if (r.update_available && r.source !== "offline") {
          notifiedVersionRef.current = r.latest_version;
          setDismissed(false);
        }
      })
      .catch(() => {});

    return () => {
      unsubAvail.then((f) => f());
      unsubSettings.then((f) => f());
      unsubState.then((f) => f());
    };
  }, []);

  async function checkNow() {
    setChecking(true);
    setFeedMessage(null);
    try {
      const r = await invoke<UpdateInfo>("check_update", { force: true });
      if (r) {
        setInfo(r);
        if (r.auto_update_enabled !== undefined) setAutoUpdate(r.auto_update_enabled);
      } else {
        setInfo({
          current_version: "1.3.1",
          engine_version: "6.1.0-ENTERPRISE",
          latest_version: "1.3.1",
          update_available: false,
          release_url: RELEASES_FALLBACK,
          source: "offline",
          error: "Update service returned an empty response.",
          auto_update_enabled: autoUpdate,
        });
      }
      setDismissed(false);
    } catch (err: any) {
      setInfo({
        current_version: info?.current_version || "1.3.1",
        engine_version: info?.engine_version || "6.1.0-ENTERPRISE",
        latest_version: info?.current_version || "1.3.1",
        update_available: false,
        release_url: RELEASES_FALLBACK,
        source: "offline",
        error: err?.message || "Unable to reach GitHub Releases.",
        auto_update_enabled: autoUpdate,
      });
      setDismissed(false);
    } finally {
      setChecking(false);
    }
  }

  async function toggleAutoUpdate() {
    try {
      const nextState = !autoUpdate;
      await invoke("set_auto_update", { enabled: nextState });
      setAutoUpdate(nextState);
    } catch (err) {
      console.error("Failed to toggle auto update:", err);
    }
  }

  async function handleDownloadVerify() {
    setVerifying(true);
    setFeedMessage(null);
    try {
      const res: any = await invoke("download_and_verify_update");
      setFeedMessage(res?.message || (res?.ok ? "Update verified and ready." : "Verification skipped."));
      if (res?.install_plan) {
        setInfo((prev) => (prev ? { ...prev, phase: res.phase, install_plan: res.install_plan } : prev));
      }
    } catch (err: any) {
      setFeedMessage(err?.message || "Failed downloading or verifying update.");
    } finally {
      setVerifying(false);
    }
  }

  async function handleReloadFeeds() {
    setReloadingFeeds(true);
    setFeedMessage(null);
    try {
      const res: any = await invoke("apply_update");
      setFeedMessage(res?.message || "Signature feeds reloaded.");
      setInfo((prev) =>
        prev
          ? {
              ...prev,
              engine_version: res?.engine_version || prev.engine_version,
            }
          : prev
      );
    } catch (err: any) {
      setFeedMessage(err?.message || "Failed to reload threat feeds.");
    } finally {
      setReloadingFeeds(false);
    }
  }

  const currentVer = info?.current_version || "1.3.1";
  const engineVer = info?.engine_version || "6.1.0-ENTERPRISE";

  if (info && !dismissed) {
    const isOffline = info.source === "offline" || Boolean(info.error);
    const hasUpdate = Boolean(info.update_available) && !isOffline;
    const downloadHref = isSafeGithubHref(info.download_url) ? info.download_url : undefined;
    const releaseHref = isSafeGithubHref(info.release_url) ? info.release_url : RELEASES_FALLBACK;
    const checksumsHref = isSafeGithubHref(info.checksums_url) ? info.checksums_url : undefined;

    const statusLabel = isOffline
      ? "Update Check Offline"
      : hasUpdate
      ? `Update Available (v${info.latest_version})`
      : `Up to Date (v${currentVer})`;

    const statusColor = isOffline ? "var(--amberl)" : hasUpdate ? "var(--vl)" : "var(--teall)";

    return (
      <div
        className={`update-banner ${hasUpdate ? "" : "update-banner--ok"}`}
        data-testid="update-banner"
        style={isOffline ? { borderColor: "var(--amber)" } : undefined}
      >
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
          <div style={{ display: "flex", flexDirection: "column" }}>
            <span style={{ fontWeight: 700, fontSize: 11, color: statusColor }}>
              {statusLabel}
            </span>
            <span style={{ fontSize: 10, color: "var(--tx2)", fontFamily: "var(--mono)" }}>
              v{currentVer} · {engineVer}
              {info.source === "cache" ? " · cached" : ""}
            </span>
          </div>
          <button
            type="button"
            onClick={() => setDismissed(true)}
            aria-label="Dismiss update status"
            style={{ color: "var(--tx2)", fontSize: 12, padding: 2 }}
          >
            ✕
          </button>
        </div>

        {isOffline && (
          <div style={{ fontSize: 10.5, color: "var(--amberl)", lineHeight: 1.35 }}>
            {info.error || "GitHub Releases could not be reached. Local protection remains active."}
          </div>
        )}

        {hasUpdate && info.release_notes && (
          <div style={{ fontSize: 10.5, color: "var(--tx1)", lineHeight: 1.4, maxHeight: 72, overflowY: "auto" }}>
            {info.release_notes}
          </div>
        )}

        {hasUpdate && (
          <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
            {downloadHref && checksumsHref && (
              <button
                type="button"
                className="btn-primary"
                disabled={verifying}
                onClick={handleDownloadVerify}
                style={{ width: "100%", height: 28, fontSize: 11 }}
              >
                {verifying ? "Verifying SHA-256…" : `Verify & Stage v${info.latest_version}`}
              </button>
            )}
            <a
              href={downloadHref || releaseHref}
              target="_blank"
              rel="noopener noreferrer"
              className="sm-btn"
              style={{
                width: "100%",
                height: 26,
                fontSize: 10.5,
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                textDecoration: "none",
              }}
            >
              {info.download_asset_name
                ? `Download ${info.download_asset_name}`
                : `Open Release v${info.latest_version}`}
            </a>
            {info.install_plan?.command && (
              <code style={{ fontSize: 9.5, color: "var(--tx2)", wordBreak: "break-all" }}>
                {info.install_plan.command}
              </code>
            )}
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 10, fontFamily: "var(--mono)" }}>
              <a
                href={releaseHref}
                target="_blank"
                rel="noopener noreferrer"
                style={{ color: "var(--tx2)", textDecoration: "underline" }}
              >
                Release notes
              </a>
              {checksumsHref && (
                <a
                  href={checksumsHref}
                  target="_blank"
                  rel="noopener noreferrer"
                  style={{ color: "var(--tx2)", textDecoration: "underline" }}
                >
                  SHA256SUMS.txt
                </a>
              )}
            </div>
          </div>
        )}

        {feedMessage && (
          <div style={{ fontSize: 10, color: "var(--teall)", lineHeight: 1.3 }}>
            {feedMessage}
          </div>
        )}

        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6, borderTop: "1px solid var(--border-dim)", paddingTop: 5 }}>
          <button
            type="button"
            onClick={toggleAutoUpdate}
            style={{
              fontSize: 10,
              fontFamily: "var(--mono)",
              color: autoUpdate ? "var(--teall)" : "var(--amberl)",
            }}
          >
            {autoUpdate ? "AUTO: ON" : "AUTO: OFF"}
          </button>
          <button
            type="button"
            onClick={handleReloadFeeds}
            disabled={reloadingFeeds}
            style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--tx2)" }}
          >
            {reloadingFeeds ? "Reloading…" : "Reload feeds"}
          </button>
          <button
            type="button"
            onClick={checkNow}
            disabled={checking}
            style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--vl)" }}
          >
            {checking ? "Checking…" : "Check"}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
      <div className="sidebar-meta-line">
        <span>v{currentVer} · {engineVer.replace(/-.*$/, "")}</span>
        <button
          type="button"
          onClick={toggleAutoUpdate}
          title="Toggle automatic update checks"
          style={{
            fontSize: 10,
            fontFamily: "var(--mono)",
            fontWeight: 600,
            color: autoUpdate ? "var(--teall)" : "var(--amberl)",
          }}
        >
          {autoUpdate ? "AUTO ON" : "AUTO OFF"}
        </button>
      </div>
      <button
        type="button"
        className="check-update-btn"
        data-testid="check-update-btn"
        onClick={checkNow}
        disabled={checking}
      >
        {checking ? "Checking GitHub…" : "Check for updates"}
      </button>
    </div>
  );
}
