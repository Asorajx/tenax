import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { Tool } from "../app/tools";
import ToolPage from "../components/ToolPage";
import "../styles/subnet.css";

/* =========================
   Subnet Calculator
   ========================= */

/* The most blocks the split picture holds, so it stays readable. */
const MAX_BLOCKS = 64;

interface Block {
  cidr: string;
  prefix: number;
  range: string;
  size: string;
  can_split: boolean;
}

interface Info {
  block: Block;
  rows: { label: string; value: string }[];
  digits: string;
  width: number;
}

interface Relation {
  inside: boolean;
  text: string;
}

interface Plan {
  subnets: { wanted: number; usable: string; block: Block }[];
  unused: string[];
}

/* The split picture is a tree: a block is either whole or cut into two halves. */
interface Node {
  block: Block;
  halves?: [Node, Node];
}

/* The whole blocks, in address order. */
function leaves(node: Node): Block[] {
  return node.halves ? node.halves.flatMap(leaves) : [node.block];
}

/* Returns a copy of the tree with the named block changed. */
function change(node: Node, cidr: string, update: (node: Node) => Node): Node {
  if (node.block.cidr === cidr) return update(node);
  if (!node.halves) return node;
  return { ...node, halves: [change(node.halves[0], cidr, update), change(node.halves[1], cidr, update)] };
}

/* The pairs of halves that can be put back together, by the cidr of each half. */
function pairs(node: Node, found = new Map<string, Block>()): Map<string, Block> {
  if (!node.halves) return found;
  const [low, high] = node.halves;
  if (!low.halves && !high.halves) {
    found.set(low.block.cidr, node.block);
    found.set(high.block.cidr, node.block);
  }
  pairs(low, found);
  return pairs(high, found);
}

/* Every answer is worked out on this PC, so it follows what is typed with no button to press. */
interface SubnetProps {
  tool: Tool;
  /* An address and prefix sent from My Network. */
  handoff: { value: string } | null;
  onHandoffUsed: () => void;
}

export default function SubnetCalculator({ tool, handoff, onHandoffUsed }: SubnetProps) {
  const [input, setInput] = useState("");
  const [info, setInfo] = useState<Info | null>(null);
  const [error, setError] = useState("");

  /* The same handoff is never handled twice. The same input changes nothing. */
  const handled = useRef<object | null>(null);
  useEffect(() => {
    if (!handoff || handled.current === handoff) return;
    handled.current = handoff;
    setInput(handoff.value);
    onHandoffUsed();
  }, [handoff]);

  /* Only the answer to the newest input is shown. */
  const latest = useRef(0);

  useEffect(() => {
    const mine = ++latest.current;
    setError("");
    if (!input.trim()) {
      setInfo(null);
      return;
    }
    invoke<Info>("subnet_info", { input }).then(
      (result) => mine === latest.current && setInfo(result),
      /* Half-typed input is not an error yet. Pressing Enter says what is wrong. */
      () => mine === latest.current && setInfo(null),
    );
  }, [input]);

  async function explain() {
    try {
      setInfo(await invoke<Info>("subnet_info", { input }));
      setError("");
    } catch (reason) {
      setError(String(reason));
    }
  }

  return (
    <ToolPage tool={tool} info={<p>{tool.privacy}</p>}>
      <form
        className="field"
        onSubmit={(event) => {
          event.preventDefault();
          explain();
        }}
      >
        <input
          type="text"
          value={input}
          maxLength={128}
          placeholder="Enter an address and size, such as 192.168.1.10/24"
          aria-label="Network"
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          onChange={(event) => setInput(event.target.value)}
        />
        {input && (
          <button type="button" className="button" onClick={() => setInput("")}>
            Clear
          </button>
        )}
      </form>

      {error && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}

      {info && (
        <>
          <dl className="subnet-rows">
            {info.rows.map((item) => (
              <div key={item.label}>
                <dt>{item.label}</dt>
                <dd>{item.value}</dd>
              </div>
            ))}
          </dl>
          <Binary info={info} />
          {/* A new network starts its picture, check and plan again. */}
          <Split key={`split-${info.block.cidr}`} start={info.block} />
          <Inside key={`inside-${info.block.cidr}`} network={info.block.cidr} />
          {info.width === 32 && <Planner key={`plan-${info.block.cidr}`} network={info.block.cidr} />}
        </>
      )}
    </ToolPage>
  );
}

/* =========================
   Binary View
   ========================= */

/* The address bit by bit for IPv4, and hex digit by hex digit for IPv6. */
function Binary({ info }: { info: Info }) {
  const { digits, width, block } = info;
  const bits = width / digits.length;
  const size = width === 32 ? 8 : 4;
  const part = (index: number) =>
    (index + 1) * bits <= block.prefix ? "network" : index * bits < block.prefix ? "mixed" : "host";

  return (
    <section className="subnet-section">
      <h2>{width === 32 ? "Binary" : "Hexadecimal"}</h2>
      <p className="subnet-digits" aria-label={`The first ${block.prefix} of ${width} bits name the network`}>
        {Array.from({ length: digits.length / size }, (_, group) => (
          <span key={group}>
            {[...digits.slice(group * size, (group + 1) * size)].map((digit, index) => (
              <span key={index} data-part={part(group * size + index)}>
                {digit}
              </span>
            ))}
          </span>
        ))}
      </p>
      <p className="subnet-legend">
        <span data-part="network">Network · {block.prefix} bits</span>
        {width === 128 && block.prefix % 4 !== 0 && <span data-part="mixed">Both</span>}
        <span data-part="host">Device · {width - block.prefix} bits</span>
      </p>
    </section>
  );
}

/* =========================
   Split Picture
   ========================= */

function Split({ start }: { start: Block }) {
  const [tree, setTree] = useState<Node>({ block: start });
  const blocks = leaves(tree);
  const joinable = pairs(tree);
  const full = blocks.length >= MAX_BLOCKS;

  async function split(block: Block) {
    if (!block.can_split || full) return;
    const [low, high] = await invoke<Block[]>("subnet_halves", { network: block.cidr });
    setTree((current) => change(current, block.cidr, (node) => ({ ...node, halves: [{ block: low }, { block: high }] })));
  }

  function join(parent: Block) {
    setTree((current) => change(current, parent.cidr, (node) => ({ block: node.block })));
  }

  if (!start.can_split) return null;

  return (
    <section className="subnet-section">
      <h2>Split</h2>
      <div className="subnet-bar">
        {blocks.map((block) => (
          <button
            key={block.cidr}
            type="button"
            style={{ flexGrow: 2 ** (start.prefix - block.prefix) }}
            disabled={!block.can_split || full}
            aria-label={`Split ${block.cidr}`}
            title={block.cidr}
            onClick={() => split(block)}
          >
            /{block.prefix}
          </button>
        ))}
      </div>
      <ul className="subnet-blocks">
        {blocks.map((block) => {
          const parent = joinable.get(block.cidr);
          return (
            <li key={block.cidr}>
              <code>{block.cidr}</code>
              <span>{block.range}</span>
              <span>{block.size}</span>
              <span className="subnet-actions">
                {block.can_split && !full && (
                  <button type="button" className="button button-small" onClick={() => split(block)}>
                    Split
                  </button>
                )}
                {parent && (
                  <button type="button" className="button button-small" onClick={() => join(parent)}>
                    Join
                  </button>
                )}
              </span>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

/* =========================
   Is It Inside?
   ========================= */

function Inside({ network }: { network: string }) {
  const [other, setOther] = useState("");
  const [result, setResult] = useState<Relation | null>(null);
  const [error, setError] = useState("");

  async function check() {
    if (!other.trim()) return;
    try {
      setResult(await invoke<Relation>("subnet_relation", { network, other }));
      setError("");
    } catch (reason) {
      setResult(null);
      setError(String(reason));
    }
  }

  return (
    <section className="subnet-section">
      <h2>Is it inside?</h2>
      <form
        className="field"
        onSubmit={(event) => {
          event.preventDefault();
          check();
        }}
      >
        <input
          type="text"
          value={other}
          maxLength={128}
          placeholder="Another address or network"
          aria-label="Another address or network"
          autoComplete="off"
          spellCheck={false}
          onChange={(event) => {
            setOther(event.target.value);
            setResult(null);
            setError("");
          }}
        />
        <button type="submit" className="button" disabled={!other.trim()}>
          Check
        </button>
      </form>
      <p className="subnet-answer" role="status" data-inside={result?.inside}>
        {result?.text ?? error}
      </p>
    </section>
  );
}

/* =========================
   Planner
   ========================= */

function Planner({ network }: { network: string }) {
  const [text, setText] = useState("");
  const [plan, setPlan] = useState<Plan | null>(null);
  const [error, setError] = useState("");

  async function make() {
    const groups = text.split(/[\s,]+/).filter(Boolean);
    setPlan(null);
    if (!groups.every((group) => /^\d{1,10}$/.test(group))) {
      setError("Enter whole numbers, such as 50, 20, 10.");
      return;
    }
    try {
      setPlan(await invoke<Plan>("subnet_plan", { network, groups: groups.map(Number) }));
      setError("");
    } catch (reason) {
      setError(String(reason));
    }
  }

  return (
    <section className="subnet-section">
      <h2>Plan subnets</h2>
      <form
        className="field"
        onSubmit={(event) => {
          event.preventDefault();
          make();
        }}
      >
        <input
          type="text"
          value={text}
          maxLength={1000}
          placeholder="Devices in each group, such as 50, 20, 10"
          aria-label="Devices in each group, including routers"
          autoComplete="off"
          spellCheck={false}
          onChange={(event) => {
            setText(event.target.value);
            setPlan(null);
            setError("");
          }}
        />
        <button type="submit" className="button" disabled={!text.trim()}>
          Plan
        </button>
      </form>
      {error && (
        <p className="subnet-answer" role="alert">
          {error}
        </p>
      )}
      {plan && (
        <>
          <ul className="subnet-blocks">
            {plan.subnets.map(({ wanted, usable, block }) => (
              <li key={block.cidr}>
                <code>{block.cidr}</code>
                <span>{block.range}</span>
                <span>
                  {wanted} of {usable} used
                </span>
              </li>
            ))}
          </ul>
          <p className="subnet-answer">
            {plan.unused.length ? `Unused: ${plan.unused.join(", ")}` : "Nothing is left over."}
          </p>
        </>
      )}
    </section>
  );
}
