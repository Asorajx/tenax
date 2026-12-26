import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { Tool } from "../app/tools";
import ActivityLog from "../components/ActivityLog";
import FindingCard, { type Finding, type FindingDetail } from "../components/Finding";
import ToolPage from "../components/ToolPage";
import VerdictBlock, { type Verdict } from "../components/VerdictBlock";
import "../styles/my-network.css";

/* =========================
   My Network
   ========================= */

/* The most devices drawn on the map. All of them are listed under Devices. */
const MAX_ON_MAP = 24;

/* It must match the Device struct in src-tauri/src/my_network/mod.rs. */
interface Device {
  label: string;
  addresses: string[];
  mac: string;
  connection: string;
  seen: string;
  private: boolean;
  router: boolean;
  this_pc: boolean;
  main: boolean;
}

interface NetworkReport {
  verdict: Verdict;
  findings: Finding[];
  devices: Device[];
  /* The DNS servers that are public addresses. */
  public_dns: string[];
}

type Send = (tool: string, value: string) => void;

const VIEWS = ["Overview", "Devices", "Map"] as const;
type View = (typeof VIEWS)[number];

type CheckState = "idle" | "loading" | "done" | "error";

/* Nothing is read until the button is pressed. */
export default function MyNetwork({ tool, onSend }: { tool: Tool; onSend: Send }) {
  const [state, setState] = useState<CheckState>("idle");
  const [report, setReport] = useState<NetworkReport | null>(null);
  const [view, setView] = useState<View>("Overview");
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState("");

  /* This PC's addresses can be opened in Subnet Calculator, and public DNS servers in IP */
  /* Information. Link-local addresses say nothing about the network. */
  function rowAction(finding: string) {
    return ({ value }: FindingDetail) => {
      if (finding === "addresses" && value.includes("/") && !value.startsWith("fe80")) {
        return { label: "Subnet Calculator", onClick: () => onSend("subnet-calc", value) };
      }
      const server = value.split(" ")[0];
      if (finding === "dns" && report?.public_dns.includes(server)) {
        return { label: "IP Information", onClick: () => onSend("ip-info", server) };
      }
      return null;
    };
  }

  async function read() {
    setState("loading");
    const started = performance.now();
    try {
      setReport(await invoke<NetworkReport>("check_my_network"));
      setSeconds((performance.now() - started) / 1000);
      setState("done");
    } catch (reason) {
      setError(String(reason));
      setState("error");
    }
  }

  return (
    <ToolPage tool={tool} info={<p>{tool.privacy}</p>}>
      <div className="message-places">
        <button type="button" className="button button-primary" disabled={state === "loading"} onClick={read}>
          {state === "loading" ? "Reading…" : report ? "Read again" : "Read this PC"}
        </button>
      </div>

      {state === "error" && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}

      {report && state !== "error" && (
        <>
          <VerdictBlock verdict={report.verdict} />
          <div className="segmented network-views" role="radiogroup" aria-label="View">
            {VIEWS.map((name) => (
              <label key={name}>
                <input type="radio" name="my-network-view" checked={view === name} onChange={() => setView(name)} />
                {name}
              </label>
            ))}
          </div>

          {view === "Overview" && (
            <div className="findings">
              {report.findings.map((finding) => (
                <FindingCard key={finding.id} finding={finding} rowAction={rowAction(finding.id)} />
              ))}
            </div>
          )}
          {view === "Devices" && <Devices devices={report.devices} onSend={onSend} />}
          {view === "Map" && <NetworkMap devices={report.devices} onSend={onSend} />}

          <ActivityLog
            title="My Network"
            findings={report.findings}
            seconds={seconds}
            result={report.verdict.headline}
            footer="Read what Windows already holds · Nothing sent or saved"
          />
        </>
      )}
    </ToolPage>
  );
}

/* =========================
   Devices
   ========================= */

function DeviceDetails({ device, onSend }: { device: Device; onSend: Send }) {
  const address = device.addresses.find((candidate) => !candidate.startsWith("fe80"));
  return (
    <>
      <span className="network-device-name">
        {device.label}
        {device.private && <span className="network-tag">Private address</span>}
      </span>
      <code>{device.addresses.join("  ·  ")}</code>
      <span>
        {device.mac && `${device.mac} · `}
        {device.connection} · {device.seen}
      </span>
      {!device.this_pc && address && (
        <button type="button" className="button button-small network-send" onClick={() => onSend("ip-info", address)}>
          IP Information
        </button>
      )}
    </>
  );
}

function Devices({ devices, onSend }: { devices: Device[]; onSend: Send }) {
  return (
    <>
      <p className="network-note">
        Only devices this PC has recently talked to. Others may be on the network.
      </p>
      <ul className="network-devices">
        {devices.map((device) => (
          <li key={`${device.connection}-${device.mac}-${device.this_pc}`}>
            <DeviceDetails device={device} onSend={onSend} />
          </li>
        ))}
      </ul>
    </>
  );
}

/* =========================
   Map
   ========================= */

/* The router, then everything on its network in one box, so no device looks plugged into another. */
/* A solid outline or line is what Windows reports, and a dashed one is assumed. */
function NetworkMap({ devices, onSend }: { devices: Device[]; onSend: Send }) {
  const [selected, setSelected] = useState<Device | null>(null);
  const router = devices.find((device) => device.router);
  const others = devices.filter((device) => device.main && !device.router);

  if (!router) {
    return <p className="network-note">There is no router to draw the network around.</p>;
  }

  const node = (device: Device) => (
    <button
      type="button"
      className="network-node"
      aria-pressed={selected === device}
      onClick={() => setSelected(selected === device ? null : device)}
    >
      <span>{device.label}</span>
      <code>{device.addresses[0]}</code>
    </button>
  );

  return (
    <>
      <div className="network-map">
        <div className="network-node">
          <span>Internet</span>
        </div>
        <span className="network-link" data-assumed="true" />
        {node(router)}
        <span className="network-link" />
        <ul>
          {others.slice(0, MAX_ON_MAP).map((device) => (
            <li key={device.mac + device.this_pc} data-assumed={!device.this_pc}>
              {node(device)}
            </li>
          ))}
        </ul>
      </div>
      <p className="network-legend">
        <span>Reported by Windows</span>
        <span data-assumed="true">Assumed</span>
        {others.length > MAX_ON_MAP && <span>{others.length - MAX_ON_MAP} more under Devices</span>}
      </p>
      {selected && (
        <div className="network-selected" role="status">
          <DeviceDetails device={selected} onSend={onSend} />
        </div>
      )}
    </>
  );
}
