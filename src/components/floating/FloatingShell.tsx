import { useEffect, useRef, type ReactNode } from "react";
import { SETTINGS_TABS } from "../../app/settingsTabs";
import { workspaceOf, WORKSPACES } from "../../app/workspaces";
import TitleBar from "./TitleBar";
import Sidebar from "./Sidebar";

/* =========================
   Floating Shell
   ========================= */

interface FloatingShellProps {
  /* The page that is showing: "home", "settings" or a tool. */
  page: string;
  onNavigate: (page: string) => void;
  /* The tool to open for a workspace, which is the one that was last open in it. */
  toolFor: (workspace: string) => string;
  /* The section of Settings that is open. */
  settingsTab: string;
  onSettingsTabChange: (tab: string) => void;
  /* The pages, already rendered. The shell only frames them. */
  children: ReactNode;
}

/* One seamless window: the title bar with the workspaces, the sidebar with the tools of the one */
/* showing or the sections of Settings, and the content. None of the tools know about the frame. */
export default function FloatingShell({
  page,
  onNavigate,
  toolFor,
  settingsTab,
  onSettingsTabChange,
  children,
}: FloatingShellProps) {
  const workspace = workspaceOf(page);

  const content = useRef<HTMLElement>(null);

  /* Each newly shown page starts scrolled to the top. */
  useEffect(() => {
    content.current?.scrollTo(0, 0);
  }, [page, settingsTab]);

  function select(id: string) {
    onNavigate(WORKSPACES.some((candidate) => candidate.id === id) ? toolFor(id) : id);
  }

  /* data-ws colours the parts that belong to the workspace you are in. */
  return (
    <div className="floating-shell" data-ws={workspace?.id ?? page}>
      <TitleBar current={workspace?.id ?? page} onSelect={select} />

      {workspace && (
        <Sidebar
          label={`Tools in ${workspace.label}`}
          kind="Tool"
          items={workspace.tools}
          active={page}
          onSelect={onNavigate}
        />
      )}
      {page === "settings" && (
        <Sidebar
          label="Settings sections"
          kind="Section"
          items={SETTINGS_TABS}
          active={settingsTab}
          onSelect={onSettingsTabChange}
        />
      )}

      <main className="floating-content" data-sidebar={workspace || page === "settings" ? "true" : undefined} ref={content}>
        {children}
      </main>
    </div>
  );
}
