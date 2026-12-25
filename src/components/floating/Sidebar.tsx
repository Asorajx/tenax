import type { KeyboardEvent } from "react";
import type { LucideIcon } from "lucide-react";
import type { Tool } from "../../app/tools";
import NetworkIndicator from "../NetworkIndicator";

/* =========================
   Sidebar
   ========================= */

export interface SidebarItem {
  id: string;
  label: string;
  icon: LucideIcon;
  /* Shown beside a tool's name when it uses the network. */
  network?: Tool["network"];
}

interface SidebarProps {
  /* What the list is, read out by screen readers, such as "Tools in Network". */
  label: string;
  /* The name beside the dropdown in a small window. */
  kind: string;
  items: SidebarItem[];
  /* The item that is showing. */
  active: string;
  onSelect: (id: string) => void;
}

/* The tools of a workspace, or the sections of Settings, listed down the left. Up and Down move */
/* between them. A small window has no room for the list, so it shows a dropdown instead. */
export default function Sidebar({ label, kind, items, active, onSelect }: SidebarProps) {
  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;

    const buttons = [...event.currentTarget.querySelectorAll<HTMLButtonElement>("[role=tab]")];
    const index = buttons.indexOf(document.activeElement as HTMLButtonElement);
    const next = buttons[(index + (event.key === "ArrowDown" ? 1 : -1) + buttons.length) % buttons.length];
    event.preventDefault();
    next.focus();
    next.click();
  }

  return (
    <div className="sidebar">
      <div className="sidebar-list" role="tablist" aria-orientation="vertical" aria-label={label} onKeyDown={onKeyDown}>
        {items.map((item) => (
          <button
            key={item.id}
            type="button"
            role="tab"
            className="sidebar-item"
            aria-selected={item.id === active}
            tabIndex={item.id === active ? 0 : -1}
            onClick={() => onSelect(item.id)}
          >
            <item.icon className="sidebar-icon" size={16} strokeWidth={1.75} aria-hidden="true" />
            {item.label}
            <NetworkIndicator level={item.network} />
          </button>
        ))}
      </div>

      <label className="sidebar-select">
        {kind}
        <select value={active} onChange={(event) => onSelect(event.target.value)}>
          {items.map((item) => (
            <option key={item.id} value={item.id}>
              {item.label}
            </option>
          ))}
        </select>
        <NetworkIndicator level={items.find((item) => item.id === active)?.network} />
      </label>
    </div>
  );
}
