// Grrrds for OpenClaw. Before a tool runs, this asks the checks in grrrds/ (Python, on this computer) and passes the answer on to
// OpenClaw's own approval prompt. It runs one program, Python with the files in this folder, and never goes online.
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PYTHON = process.platform === "win32" ? "python" : "python3";
const FAILED = "Grrrds couldn't check this action. It needs Python 3.9 or newer. Go ahead only if you're sure, or remove the Grrrds plugin.";

/** Python gets only what it needs to start. Keys in OpenClaw's environment aren't passed on. */
function surroundings() {
  const keep = ["HOME", "PATH", "LANG", "LC_ALL", "USERPROFILE", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP"];
  return Object.fromEntries(keep.filter((k) => process.env[k]).map((k) => [k, process.env[k]]));
}

function check(message) {
  return new Promise((resolve) => {
    const failed = () => resolve({ do: "ask", text: FAILED, marks: {} });
    let out = "";
    // -I: nothing from the current folder can take the place of these files.
    const child = spawn(PYTHON, ["-I", path.join(HERE, "run.py"), "hook"], { cwd: HERE, env: surroundings(), stdio: ["pipe", "pipe", "ignore"], windowsHide: true });
    const timer = setTimeout(() => { child.kill(); failed(); }, 14_000);
    child.on("error", () => { clearTimeout(timer); failed(); });
    child.stdin.on("error", () => {});
    child.stdout.setEncoding("utf8").on("data", (d) => { out += d; });
    child.on("close", () => {
      clearTimeout(timer);
      try {
        const answer = JSON.parse(out);
        if (["pass", "ask", "block"].includes(answer.do)) return resolve(answer);
      } catch { /* not an answer */ }
      failed();
    });
    child.stdin.end(JSON.stringify(message));
  });
}

export default definePluginEntry({
  id: "grrrds",
  name: "Grrrds",
  description: "Asks before a new skill or connector is used, and refuses ones with serious warning signs.",
  register(api) {
    const places = (agent) => {
      const config = api.runtime.config?.current?.() ?? api.config;
      const quietly = (get) => { try { return get() ?? ""; } catch { return ""; } };
      return {
        state: quietly(() => api.runtime.state.resolveStateDir(process.env)),
        config: process.env.OPENCLAW_CONFIG_PATH ?? "",
        workspace: quietly(() => api.runtime.agent.resolveAgentWorkspaceDir(config, agent || "main")),
        bundled: quietly(() => path.dirname(path.dirname(fileURLToPath(import.meta.resolve("openclaw/plugin-sdk/plugin-entry"))).replace(/[/\\]plugin-sdk$/, ""))),
        dirs: config?.skills?.load?.extraDirs ?? [],
      };
    };

    api.on("before_tool_call", async (event, ctx) => {
      const where = places(ctx.agentId);
      const answer = await check({
        event: "tool", tool: event.toolName, kind: event.toolKind ?? "", params: event.params, paths: event.derivedPaths ?? [],
        session: ctx.sessionId ?? ctx.sessionKey ?? "", places: where,
      });
      if (answer.do === "block") return { block: true, blockReason: answer.text };
      if (answer.do !== "ask") return;
      return {
        requireApproval: {
          title: `Grrrds: check ${event.toolName}`.slice(0, 80),
          description: answer.text.length > 500 ? `${answer.text.slice(0, 499)}…` : answer.text,
          severity: "warning",
          allowedDecisions: ["allow-once", "deny"],       // approving for good happens in your own terminal
          async onResolution(decision) {
            if (decision === "allow-once" && Object.keys(answer.marks ?? {}).length) await check({ event: "yes", marks: answer.marks });
          },
        },
      };
    }, { priority: 100, timeoutMs: 15_000 });

    api.on("before_install", async (event) => {
      const answer = await check({ event: "install", target: event.targetType, path: event.sourcePath, places: places("") });
      if (answer.do === "block") return { block: true, blockReason: answer.text };
      if (answer.do === "ask") return { block: true, blockReason: FAILED };       // OpenClaw can't ask here
    }, { timeoutMs: 15_000 });
  },
});
