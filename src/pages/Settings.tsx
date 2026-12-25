import type { Theme } from "../app/theme";
import About from "./About";

/* =========================
   Settings
   ========================= */

const THEMES: { value: Theme; label: string }[] = [
  { value: "dark", label: "Dark" },
  { value: "light", label: "Light" },
  { value: "system", label: "System" },
];

const SHORTCUTS = [
  { keys: "Ctrl + 1", action: "Home" },
  { keys: "Ctrl + 2 to 4", action: "Switch between workspaces" },
  { keys: "Ctrl + Tab", action: "Next section (Shift for previous)" },
  { keys: "Ctrl + F", action: "Find in page" },
  { keys: "Ctrl + ,", action: "Settings" },
  { keys: "Ctrl + Shift + L", action: "Switch between light and dark" },
  { keys: "Arrow keys", action: "Move through the navigation" },
];

interface SettingsProps {
  theme: Theme;
  onThemeChange: (theme: Theme) => void;
  /* The section that is open, chosen in the sidebar. */
  tab: string;
}

export default function Settings({ theme, onThemeChange, tab }: SettingsProps) {
  return (
    <>
      <header className="page-header">
        <h1>Settings</h1>
      </header>

      {/* A new section reveals itself, as the tool pages do. */}
      <div className="settings-content" key={tab}>
        {tab === "general" && (
          <>
            <section className="section">
              <h2>Appearance</h2>
              <div className="panel">
                <div className="row">
                  <span className="row-text">
                    <span className="row-title" id="theme-label">Theme</span>
                  </span>
                  <div className="segmented" role="radiogroup" aria-labelledby="theme-label">
                    {THEMES.map((option) => (
                      <label key={option.value}>
                        <input
                          type="radio"
                          name="theme"
                          checked={theme === option.value}
                          onChange={() => onThemeChange(option.value)}
                        />
                        {option.label}
                      </label>
                    ))}
                  </div>
                </div>
              </div>
            </section>
            <section className="section">
              <h2>Keyboard shortcuts</h2>
              <div className="panel">
                {SHORTCUTS.map((shortcut) => (
                  <div key={shortcut.keys} className="row">
                    <span>{shortcut.action}</span>
                    <kbd>{shortcut.keys}</kbd>
                  </div>
                ))}
              </div>
            </section>
          </>
        )}

        {tab === "about" && <About />}
      </div>
    </>
  );
}
