import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  CheckCircle2,
  CircleAlert,
  Code2,
  FileCode2,
  FilePlus2,
  Play,
  Plug,
  Settings as SettingsIcon,
  Sparkles,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import "./App.css";

type ViewTab = "editor" | "console" | "settings";

interface ScriptTab {
  id: number;
  name: string;
  content: string;
}

interface IndigoSettings {
  RakNetEnabled: boolean;
  RedirectOutput: boolean;
  AutoAttach: boolean;
  TopMost: boolean;
}

function App() {
  const [view, setView] = useState<ViewTab>("editor");
  const [connected, setConnected] = useState(false);
  const [statusMsg, setStatusMsg] = useState("Ready");
  const [logs, setLogs] = useState<string[]>([
    "[Indigo] Catppuccin Mocha workspace initialized.",
  ]);
  const [tabs, setTabs] = useState<ScriptTab[]>([
    {
      id: 1,
      name: "main.luau",
      content: 'print("Hello from Indigo!")\n',
    },
  ]);
  const [activeTabId, setActiveTabId] = useState(1);
  const [settings, setSettings] = useState<IndigoSettings>({
    RakNetEnabled: false,
    RedirectOutput: true,
    AutoAttach: false,
    TopMost: false,
  });

  const activeTab = tabs.find((t) => t.id === activeTabId) ?? tabs[0];

  const appendLog = (line: string) => {
    setLogs((prev) => [...prev.slice(-199), line]);
  };

  useEffect(() => {
    invoke<IndigoSettings>("get_settings")
      .then(setSettings)
      .catch(() => {});

    const timer = setInterval(() => {
      invoke<boolean>("check_connection")
        .then(setConnected)
        .catch(() => setConnected(false));
    }, 2000);
    return () => clearInterval(timer);
  }, []);

  async function handleAttach() {
    setStatusMsg("Attaching...");
    try {
      const msg = await invoke<string>("attach_roblox");
      setConnected(true);
      setStatusMsg(msg);
      appendLog(`[Attach] ${msg}`);
    } catch (err) {
      const msg = String(err);
      setStatusMsg(msg);
      appendLog(`[Attach Error] ${msg}`);
    }
  }

  async function handleExecute() {
    if (!activeTab?.content.trim()) return;
    try {
      await invoke("execute_script", { script: activeTab.content });
      setStatusMsg(`Executed ${activeTab.name}`);
      appendLog(`[Exec] Sent ${activeTab.name} (${activeTab.content.length} chars)`);
    } catch (err) {
      const msg = String(err);
      setStatusMsg(msg);
      appendLog(`[Exec Error] ${msg}`);
    }
  }

  function addTab() {
    const nextId = (tabs[tabs.length - 1]?.id ?? 0) + 1;
    setTabs((prev) => [
      ...prev,
      { id: nextId, name: `script_${nextId}.luau`, content: "" },
    ]);
    setActiveTabId(nextId);
  }

  function closeTab(id: number) {
    if (tabs.length <= 1) return;
    const filtered = tabs.filter((t) => t.id !== id);
    setTabs(filtered);
    if (activeTabId === id && filtered[0]) {
      setActiveTabId(filtered[0].id);
    }
  }

  async function toggleSetting(key: keyof IndigoSettings) {
    const updated = { ...settings, [key]: !settings[key] };
    setSettings(updated);
    try {
      await invoke("save_settings", { settings: updated });
      appendLog(`[Settings] ${key} = ${updated[key]}`);
    } catch (err) {
      appendLog(`[Settings Error] ${String(err)}`);
    }
  }

  return (
    <div className="indigo-shell">
      <header className="topbar">
        <div className="brand">
          <Sparkles size={18} />
          <span>Indigo</span>
        </div>
        <div className={`status-pill ${connected ? "connected" : ""}`}>
          {connected ? <CheckCircle2 size={14} /> : <CircleAlert size={14} />}
          <span>{connected ? "Connected (127.0.0.1:6969)" : "Detached"}</span>
        </div>
      </header>

      <aside className="rail">
        <button
          className={`rail-btn ${view === "editor" ? "active" : ""}`}
          title="Editor"
          onClick={() => setView("editor")}
        >
          <Code2 size={18} />
        </button>
        <button
          className={`rail-btn ${view === "console" ? "active" : ""}`}
          title="Console"
          onClick={() => setView("console")}
        >
          <Terminal size={18} />
        </button>
        <button
          className={`rail-btn ${view === "settings" ? "active" : ""}`}
          title="Settings"
          onClick={() => setView("settings")}
        >
          <SettingsIcon size={18} />
        </button>
      </aside>

      <main className="workspace">
        {view === "editor" && (
          <>
            <div className="tabbar">
              {tabs.map((tab) => (
                <button
                  key={tab.id}
                  className={`tab ${tab.id === activeTab.id ? "active" : ""}`}
                  onClick={() => setActiveTabId(tab.id)}
                >
                  <FileCode2 size={14} />
                  <span>{tab.name}</span>
                  {tabs.length > 1 && (
                    <span
                      className="tab-close"
                      onClick={(e) => {
                        e.stopPropagation();
                        closeTab(tab.id);
                      }}
                    >
                      <X size={13} />
                    </span>
                  )}
                </button>
              ))}
              <button className="tab" onClick={addTab} title="New Script">
                <FilePlus2 size={14} />
              </button>
            </div>

            <div className="editor-area">
              <textarea
                className="code-input"
                spellCheck={false}
                value={activeTab.content}
                onChange={(e) => {
                  const val = e.currentTarget.value;
                  setTabs((prev) =>
                    prev.map((t) =>
                      t.id === activeTab.id ? { ...t, content: val } : t
                    )
                  );
                }}
                placeholder="-- Write Luau script here..."
              />
              <div className="toolbar">
                <div className="toolbar-group">
                  <button className="btn btn-primary" onClick={handleExecute}>
                    <Play size={15} />
                    <span>Execute</span>
                  </button>
                  <button
                    className="btn"
                    onClick={() =>
                      setTabs((prev) =>
                        prev.map((t) =>
                          t.id === activeTab.id ? { ...t, content: "" } : t
                        )
                      )
                    }
                  >
                    <Trash2 size={15} />
                    <span>Clear</span>
                  </button>
                </div>
                <button className="btn btn-attach" onClick={handleAttach}>
                  <Plug size={15} />
                  <span>{connected ? "Attached" : "Attach"}</span>
                </button>
              </div>
            </div>
          </>
        )}

        {view === "console" && (
          <div className="panel-card" style={{ flex: 1 }}>
            <div className="toolbar">
              <strong>Output Console</strong>
              <button className="btn" onClick={() => setLogs([])}>
                <Trash2 size={14} />
                <span>Clear</span>
              </button>
            </div>
            <pre className="console-log">{logs.join("\n")}</pre>
          </div>
        )}

        {view === "settings" && (
          <div className="panel-card" style={{ flex: 1 }}>
            <strong>Indigo Settings</strong>
            {(
              [
                ["RedirectOutput", "Redirect Roblox Output"],
                ["RakNetEnabled", "Enable RakNet Hook"],
                ["AutoAttach", "Auto Attach"],
                ["TopMost", "Always On Top"],
              ] as const
            ).map(([key, label]) => (
              <div className="setting-row" key={key}>
                <span>{label}</span>
                <button className="btn" onClick={() => toggleSetting(key)}>
                  {settings[key] ? "Enabled" : "Disabled"}
                </button>
              </div>
            ))}
          </div>
        )}
      </main>

      <footer className="statusbar">
        <span>{statusMsg}</span>
        <span>Catppuccin Mocha • Indigo</span>
      </footer>
    </div>
  );
}

export default App;
