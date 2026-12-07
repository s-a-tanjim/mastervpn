import {
  Check,
  KeyRound,
  LogOut,
  Monitor,
  Moon,
  SlidersHorizontal,
  Sun,
} from "lucide-react";
import { isDesktop } from "../bridge";
export type Theme = "light" | "dark" | "system";

export function Settings({
  theme,
  setTheme,
  onQuit,
}: {
  theme: Theme;
  setTheme: (theme: Theme) => void;
  onQuit?: () => void;
}) {
  return (
    <div className="settings-stack">
      <section className="details-panel settings-panel">
        <div className="section-heading">
          <div>
            <h2>Appearance</h2>
            <p className="section-description">
              Choose a theme, or follow your system preference.
            </p>
          </div>
        </div>
        <div className="theme-options">
          {(
            [
              { id: "light", label: "Light", icon: Sun },
              { id: "dark", label: "Dark", icon: Moon },
              { id: "system", label: "System", icon: Monitor },
            ] as const
          ).map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              className={`theme-option ${theme === id ? "selected" : ""}`}
              aria-pressed={theme === id}
              onClick={() => setTheme(id)}
            >
              {id === "system" ? (
                <span
                  className="theme-preview theme-preview-system"
                  aria-hidden="true"
                >
                  <span className="preview-half preview-half-light">
                    <span className="preview-rail" />
                    <span className="preview-body">
                      <span className="preview-bar" />
                      <span className="preview-card" />
                    </span>
                  </span>
                  <span className="preview-half preview-half-dark">
                    <span className="preview-body">
                      <span className="preview-bar" />
                      <span className="preview-card" />
                    </span>
                  </span>
                </span>
              ) : (
                <span
                  className={`theme-preview theme-preview-${id}`}
                  aria-hidden="true"
                >
                  <span className="preview-rail" />
                  <span className="preview-body">
                    <span className="preview-bar" />
                    <span className="preview-card" />
                  </span>
                </span>
              )}
              <span className="theme-option-footer">
                <Icon size={15} />
                <span>{label}</span>
                {theme === id && <Check size={15} className="theme-check" />}
              </span>
            </button>
          ))}
        </div>
      </section>

      <div className="settings-info-grid">
        <section className="details-panel settings-card">
          <div className="settings-card-head">
            <KeyRound size={16} />
            <h3>Credentials belong on your device</h3>
          </div>
          <p>
            Choose system-keychain or session-only storage when you import a
            profile. Session-only profiles are removed when you quit MasterVPN.
          </p>
        </section>

        <section className="details-panel settings-card">
          <div className="settings-card-head">
            <SlidersHorizontal size={16} />
            <h3>Connection preferences</h3>
          </div>
          <p>
            Auto-connect, kill switch, and split-tunneling controls will become
            available with verified VPN-engine support.
          </p>
        </section>
      </div>

      {isDesktop() && onQuit && (
        <section className="details-panel settings-quit">
          <div>
            <h3>Quit the desktop</h3>
            <p>
              The controller manages VPN sessions independently. Review the
              connection state before closing MasterVPN.
            </p>
          </div>
          <button className="button secondary small" onClick={onQuit}>
            <LogOut size={15} />
            Quit MasterVPN…
          </button>
        </section>
      )}
    </div>
  );
}
