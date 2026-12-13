import { createSignal, For, Show, onMount, onCleanup } from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

type Line = { line: string; kind: string };

const MODULES = ["all", "poodle", "drown", "freak", "logjam", "anonymous", "crime", "heart", "ccs"];

export default function App() {
  const [target, setTarget] = createSignal("example.com");
  const [port, setPort] = createSignal("443");
  const [module, setModule] = createSignal("all");
  const [info, setInfo] = createSignal(false);
  const [timeout, setTimeoutMs] = createSignal(5000);
  const [running, setRunning] = createSignal(false);
  const [status, setStatus] = createSignal("idle");
  const [lines, setLines] = createSignal<Line[]>([]);
  const [exportPath, setExportPath] = createSignal("");

  let unlisten: (() => void) | undefined;
  onMount(async () => {
    const u1 = await listen<Line>("scan-line", (e) => setLines((l) => [...l, e.payload]));
    const u2 = await listen<string>("scan-status", (e) => setStatus(e.payload));
    const u3 = await listen<string>("scan-finished", (e) => {
      setRunning(false);
      setStatus(e.payload ? "error: " + e.payload : "finished");
    });
    unlisten = () => { u1(); u2(); u3(); };
  });
  onCleanup(() => unlisten?.());

  async function start() {
    setLines([]);
    setExportPath("");
    setRunning(true);
    setStatus("starting...");
    try {
      await invoke("start_scan", {
        cfg: {
          target: target(),
          port: Number(port()) || 443,
          module: info() ? "info" : module(),
          timeout: timeout(),
        },
      });
    } catch (e) {
      setRunning(false);
      setStatus("error: " + String(e));
    }
  }

  async function stop() {
    await invoke("stop_scan");
    setStatus("stopping...");
  }

  async function exportLog() {
    const text = lines().map((l) => l.line).join("\n");
    const path = await invoke<string>("export_log", { text });
    setExportPath(path);
  }

  return (
    <main>
      <header>
        <h1>TlsHound</h1>
        <p class="sub">SSL/TLS vulnerability scanner</p>
      </header>

      <section class="card">
        <div class="row">
          <label>Target
            <input value={target()} onInput={(e) => setTarget(e.currentTarget.value)}
              autocapitalize="off" autocorrect="off" spellcheck={false} />
          </label>
          <label>Port
            <input type="number" min="1" max="65535" value={port()}
              onInput={(e) => setPort(e.currentTarget.value)} />
          </label>
        </div>

        <label>Module
          <select value={module()} disabled={info()} onChange={(e) => setModule(e.currentTarget.value)}>
            <For each={MODULES}>{(m) => <option>{m}</option>}</For>
          </select>
        </label>

        <div class="row">
          <label>Timeout (ms)
            <input type="number" min="100" value={timeout()}
              onInput={(e) => setTimeoutMs(+e.currentTarget.value || 5000)} />
          </label>
          <label class="inline" style="align-self:end">
            <input type="checkbox" checked={info()} onChange={(e) => setInfo(e.currentTarget.checked)} /> info analysis
          </label>
        </div>

        <div class="row">
          <button class="primary" disabled={running() || !target()} onClick={start}>Start</button>
          <button disabled={!running()} onClick={stop}>Stop</button>
        </div>
        <p class="status">status: {status()}</p>
      </section>

      <section class="card">
        <div class="row between">
          <h2>Results ({lines().length})</h2>
          <button disabled={lines().length === 0} onClick={exportLog}>Export</button>
        </div>
        <Show when={exportPath()}><p class="path">{exportPath()}</p></Show>
        <Show when={lines().length > 0} fallback={<p class="empty">Nothing yet.</p>}>
          <pre class="log">
            <For each={lines()}>{(l) => <span class={l.kind === "err" ? "err" : ""}>{l.line}{"\n"}</span>}</For>
          </pre>
        </Show>
      </section>

      <footer>Authorized testing only.</footer>
    </main>
  );
}
