import { useCallback, useEffect, useState } from "react";
import { useTheme } from "./app/theme";
import { useWindowMode } from "./app/window";
import { useLastTools, workspaceOf, WORKSPACES } from "./app/workspaces";
import { ALL_TOOLS } from "./app/tools";
import type { CaseView } from "./app/cases";
import FindBar from "./components/FindBar";
import FloatingShell from "./components/floating/FloatingShell";
import Alerts from "./pages/Alerts";
import Report from "./pages/Report";
import { CaseContext } from "./app/caseContext";
import Cases from "./pages/Cases";
import Connections from "./pages/Connections";
import DnsLookup from "./pages/DnsLookup";
import IpInformation from "./pages/IpInformation";
import EncryptFiles from "./pages/EncryptFiles";
import Evidence from "./pages/Evidence";
import IntegrityWatch from "./pages/IntegrityWatch";
import MessageChecker from "./pages/MessageChecker";
import MyNetwork from "./pages/MyNetwork";
import FileChecker from "./pages/FileChecker";
import SubnetCalculator from "./pages/SubnetCalculator";
import TlsCertificate from "./pages/TlsCertificate";
import Timeline from "./pages/Timeline";
import HomeMinimal from "./pages/HomeMinimal";
import PasswordCheck from "./pages/PasswordCheck";
import PasswordGenerator from "./pages/PasswordGenerator";
import Permissions from "./pages/Permissions";
import StartupItems from "./pages/StartupItems";
import QrChecker from "./pages/QrChecker";
import Settings from "./pages/Settings";
import UrlChecker from "./pages/UrlChecker";
import WebsiteSecurity from "./pages/WebsiteSecurity";
import WindowsSecurity from "./pages/WindowsSecurity";

/* =========================
   App
   ========================= */

/* Ctrl + 1 opens Home, Ctrl + 2 to 5 open the first tool of each workspace. Ctrl + Tab and */
/* Ctrl + Shift + Tab go round those five in order. */
const SHORTCUT_PAGES = ["home", ...WORKSPACES.map((workspace) => workspace.tools[0].id)];

export default function App() {
  /* The current page is plain state, so no router is needed. */
  const [page, setPage] = useState("home");
  const toolFor = useLastTools(page);
  const [theme, setTheme] = useTheme();

  /* The section of Settings that is open. */
  const [settingsTab, setSettingsTab] = useState("general");

  /* The case that is open in Investigate. Closing Tenax closes it. */
  const [openCase, setOpenCase] = useState<CaseView | null>(null);

  /* The window follows the theme: its title bar and backdrop. */
  useWindowMode(theme);

  /* A value sent from one tool to another, such as a password or a link. It is kept in memory */
  /* only, and cleared as soon as the other tool has it. */
  const [handoff, setHandoff] = useState<{ tool: string; value: string } | null>(null);
  const clearHandoff = useCallback(() => setHandoff(null), []);
  /* A file one tool hands to another, such as an email attachment to the File Checker. */
  const [fileHandoff, setFileHandoff] = useState<{ tool: string; file: File } | null>(null);
  const clearFileHandoff = useCallback(() => setFileHandoff(null), []);
  function sendFile(tool: string, file: File) {
    setFileHandoff({ tool, file });
    setPage(tool);
  }
  const fileFor = (tool: string) => (fileHandoff?.tool === tool ? fileHandoff : null);

  function sendTo(tool: string, value: string) {
    setHandoff({ tool, value });
    setPage(tool);
  }

  /* The Home screen can open Windows Security at one card. The card is scrolled to once, then forgotten. */
  const [focusFinding, setFocusFinding] = useState<string | null>(null);
  const clearFocusFinding = useCallback(() => setFocusFinding(null), []);
  function openFinding(finding: string) {
    setFocusFinding(finding);
    setPage("windows-security");
  }

  /* The Message Checker can send a link to the URL Checker once that tool is built. Until */
  /* then it is not offered, so there is no button that leads nowhere. */
  const urlChecker = ALL_TOOLS.find((candidate) => candidate.id === "url-check");
  const analyseUrl = urlChecker?.ready ? (url: string) => sendTo("url-check", url) : undefined;

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (!event.ctrlKey || event.altKey) return;

      const shortcutPage = SHORTCUT_PAGES[Number(event.key) - 1];
      if (event.key === "Tab") {
        /* Round the five sections: Home, then the four workspaces. From Settings, forwards goes to Home and */
        /* backwards to the last one. A workspace comes back to the tool last open in it. */
        const sections = SHORTCUT_PAGES;
        const here =
          page === "home"
            ? 0
            : WORKSPACES.findIndex((workspace) => workspace.id === workspaceOf(page)?.id) + 1 || -1;
        const next =
          here === -1
            ? event.shiftKey
              ? sections.length - 1
              : 0
            : (here + (event.shiftKey ? -1 : 1) + sections.length) % sections.length;
        setPage(next > 0 ? toolFor(WORKSPACES[next - 1].id) : sections[next]);
      } else if (event.shiftKey && event.key.toLowerCase() === "l") {
        setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
      } else if (event.key === ",") {
        setPage("settings");
      } else if (shortcutPage && !event.shiftKey) {
        setPage(shortcutPage);
      } else {
        return;
      }
      event.preventDefault();
    }

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [setTheme, page, toolFor]);

  /* The window takes dropped files itself, so one dropped where nothing expects it must not make */
  /* the window open it. Text can still be dragged into a text box. */
  useEffect(() => {
    function refuse(event: DragEvent) {
      /* A page that takes the drop has already handled it. */
      if (event.defaultPrevented) return;
      const typing = event.target instanceof Element && event.target.closest("input, textarea");
      if (typing && !event.dataTransfer?.types.includes("Files")) return;
      event.preventDefault();
      if (event.type === "dragover" && event.dataTransfer) event.dataTransfer.dropEffect = "none";
    }
    window.addEventListener("dragover", refuse);
    window.addEventListener("drop", refuse);
    return () => {
      window.removeEventListener("dragover", refuse);
      window.removeEventListener("drop", refuse);
    };
  }, []);

  /* Every page that has been opened stays loaded, so a tool keeps its results */
  /* when you switch to another page and come back. */
  const [opened, setOpened] = useState([page]);
  if (!opened.includes(page)) setOpened([...opened, page]);

  function renderPage(id: string) {
    const tool = ALL_TOOLS.find((candidate) => candidate.id === id);

    if (id === "home") {
      return <HomeMinimal onOpen={(workspace) => setPage(toolFor(workspace))} onOpenTool={setPage} onOpenFinding={openFinding} />;
    }
    if (id === "settings") {
      return <Settings theme={theme} onThemeChange={setTheme} tab={settingsTab} />;
    }
    if (tool?.id === "url-check") {
      return (
        <UrlChecker
          tool={tool}
          handoff={handoff?.tool === "url-check" ? handoff : null}
          onHandoffUsed={clearHandoff}
          onSend={sendTo}
        />
      );
    }
    if (tool?.id === "qr-check") {
      return <QrChecker tool={tool} handoff={fileFor("qr-check")} onHandoffUsed={clearFileHandoff} onAnalyseUrl={analyseUrl} />;
    }
    if (tool?.id === "dns-lookup") {
      return (
        <DnsLookup
          tool={tool}
          handoff={handoff?.tool === "dns-lookup" ? handoff : null}
          onHandoffUsed={clearHandoff}
          onSend={sendTo}
        />
      );
    }
    if (tool?.id === "ip-info") {
      return (
        <IpInformation
          tool={tool}
          handoff={handoff?.tool === "ip-info" ? handoff : null}
          onHandoffUsed={clearHandoff}
        />
      );
    }
    if (tool?.id === "tls-check") {
      return (
        <TlsCertificate
          tool={tool}
          handoff={handoff?.tool === "tls-check" ? handoff : null}
          onHandoffUsed={clearHandoff}
          onSend={sendTo}
        />
      );
    }
    if (tool?.id === "cases") {
      return <Cases tool={tool} openCase={openCase} onOpenCase={setOpenCase} onShowEvidence={() => setPage("evidence")} />;
    }
    if (tool?.id === "evidence") {
      return <Evidence tool={tool} openCase={openCase} onOpenCase={setOpenCase} onShowCases={() => setPage("cases")} />;
    }
    if (tool?.id === "timeline") {
      /* The key gives each case its own search. */
      return (
        <Timeline key={openCase?.folder ?? ""} tool={tool} openCase={openCase} onOpenCase={setOpenCase} onShowCases={() => setPage("cases")} onShowEvidence={() => setPage("evidence")} />
      );
    }
    if (tool?.id === "alerts") {
      return (
        <Alerts
          key={openCase?.folder ?? ""}
          tool={tool}
          openCase={openCase}
          onOpenCase={setOpenCase}
          onShowCases={() => setPage("cases")}
          onShowEvidence={() => setPage("evidence")}
        />
      );
    }
    if (tool?.id === "report") {
      return <Report key={openCase?.folder ?? ""} tool={tool} openCase={openCase} onOpenCase={setOpenCase} onShowCases={() => setPage("cases")} />;
    }
    if (tool?.id === "connections") return <Connections tool={tool} onSend={sendTo} />;
    if (tool?.id === "my-network") return <MyNetwork tool={tool} onSend={sendTo} />;
    if (tool?.id === "subnet-calc") {
      return (
        <SubnetCalculator
          tool={tool}
          handoff={handoff?.tool === "subnet-calc" ? handoff : null}
          onHandoffUsed={clearHandoff}
        />
      );
    }
    if (tool?.id === "web-check") {
      return (
        <WebsiteSecurity
          tool={tool}
          handoff={handoff?.tool === "web-check" ? handoff : null}
          onHandoffUsed={clearHandoff}
          onSend={sendTo}
        />
      );
    }
    if (tool?.id === "message-check") {
      return (
        <MessageChecker
          tool={tool}
          handoff={fileFor(tool.id)}
          onHandoffUsed={clearFileHandoff}
          onSendFile={sendFile}
          onAnalyseUrl={analyseUrl}
        />
      );
    }
    if (tool?.id === "file-check") {
      return (
        <FileChecker
          tool={tool}
          handoff={fileFor(tool.id)}
          onHandoffUsed={clearFileHandoff}
          location={handoff?.tool === "file-check" ? handoff : null}
          onLocationUsed={clearHandoff}
          onSendFile={sendFile}
          onAnalyseUrl={analyseUrl}
        />
      );
    }
    if (tool?.id === "password-check") return <PasswordCheck tool={tool} active={id === page} />;
    if (tool?.id === "password-generator") return <PasswordGenerator tool={tool} active={id === page} />;
    if (tool?.id === "startup-items") return <StartupItems tool={tool} onSend={sendTo} />;
    if (tool?.id === "encrypt-files") return <EncryptFiles tool={tool} active={id === page} />;
    if (tool?.id === "integrity-watch") return <IntegrityWatch tool={tool} onSend={sendTo} />;
    if (tool?.id === "permissions") {
      return (
        <Permissions
          tool={tool}
          handoff={handoff?.tool === "permissions" ? handoff : null}
          onHandoffUsed={clearHandoff}
        />
      );
    }
    if (tool?.id === "windows-security") return <WindowsSecurity tool={tool} focus={focusFinding} onFocused={clearFocusFinding} />;
    return null;
  }

  const pages = opened.map((id) => (
    <div key={id} className="content-inner" hidden={id !== page}>
      {renderPage(id)}
    </div>
  ));

  return (
    <>
      <FloatingShell
        page={page}
        onNavigate={setPage}
        toolFor={toolFor}
        settingsTab={settingsTab}
        onSettingsTabChange={setSettingsTab}
      >
        <CaseContext.Provider value={{ openCase, onOpenCase: setOpenCase }}>{pages}</CaseContext.Provider>
      </FloatingShell>
      <FindBar />
    </>
  );
}
