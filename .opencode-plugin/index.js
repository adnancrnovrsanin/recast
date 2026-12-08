import { execFileSync } from "node:child_process";

const STATE_MARKER = "<RECAST-STATE>";

function defaultInvokeHook(root, recastBin) {
  return execFileSync(recastBin, ["hook", "session-start", "--host", "opencode"], {
    cwd: root,
    input: JSON.stringify({ cwd: root }),
    encoding: "utf8",
    timeout: 5000,
    windowsHide: true,
    stdio: ["pipe", "pipe", "ignore"],
  });
}

function hasInjectedState(system) {
  return system.some((entry) => {
    const text =
      typeof entry === "string" ? entry : (entry?.text ?? entry?.content ?? "");
    return typeof text === "string" && text.includes(STATE_MARKER);
  });
}

/**
 * Create an idempotent OpenCode system-context handler backed by `recast hook session-start`.
 */
export function createContextHandler({
  root = process.cwd(),
  recastBin = "recast",
  invokeHook,
  warn = (message) => process.stderr.write(message),
} = {}) {
  let warned = false;
  const runHook = invokeHook ?? ((cwd) => defaultInvokeHook(cwd, recastBin));

  return function handleContext(event) {
    if (!event || !Array.isArray(event.system)) {
      return;
    }
    if (hasInjectedState(event.system)) {
      return;
    }

    let raw;
    try {
      raw = runHook(root);
    } catch (err) {
      if (!warned) {
        warned = true;
        warn(`recast opencode shim failing open: ${err?.message || err}\n`);
      }
      return;
    }

    if (typeof raw !== "string" || raw.trim().length === 0) {
      return;
    }

    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      if (!warned) {
        warned = true;
        warn(
          `recast opencode shim received invalid JSON and is failing open: ${err?.message || err}\n`,
        );
      }
      return;
    }

    if (typeof parsed?.context === "string" && parsed.context.length > 0) {
      event.system.push({ text: parsed.context });
    }
  };
}

const plugin = {
  id: "recast",
  setup(ctx) {
    const root = ctx?.directory || ctx?.worktree || process.cwd();
    const handler = createContextHandler({ root });
    if (typeof ctx?.on === "function") {
      ctx.on("experimental.chat.system.transform", handler);
    }
    return {
      "experimental.chat.system.transform": (_input, output) => {
        handler(output ?? _input);
      },
    };
  },
};

export default plugin;
