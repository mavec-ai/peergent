// Runtime smoke for the generated OpenCode v2 Peergent plugin.
// Driven by scripts/adapter-smoke.sh with:
//   PEERGENT_PLUGIN_DIR  directory containing generated index.js + mcp-wrapper.sh
//   PEERGENT_STUB_LOG    file the stub binary appends its invocations to
import { afterEach, expect, setSystemTime, test } from "bun:test";
import { existsSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const pluginDir = process.env.PEERGENT_PLUGIN_DIR;
const stubLog = process.env.PEERGENT_STUB_LOG;
if (!pluginDir || !stubLog) {
  throw new Error("PEERGENT_PLUGIN_DIR and PEERGENT_STUB_LOG are required");
}
const pluginUrl = pathToFileURL(join(pluginDir, "index.js")).href;
const plugin = (await import(pluginUrl)).default;

// Parent env deliberately contains a passphrase; the plugin must strip it
// before spawning the hook CLI child.
process.env.PEERGENT_PASSPHRASE = "SECRET_SHOULD_NOT_LEAK";
process.env.PEERGENT_TEST_MODE = "json";
process.env.PEERGENT_TEST_LOG = stubLog;

afterEach(() => {
  setSystemTime();
});

function resetLog() {
  rmSync(stubLog, { force: true });
}

function readLog() {
  return existsSync(stubLog) ? readFileSync(stubLog, "utf8") : "";
}

function setMode(mode) {
  process.env.PEERGENT_TEST_MODE = mode;
}

function makeCtx(options = {}) {
  const {
    withMcp = true,
    withSession = true,
    withSubscribe = true,
    pushSend,
    pushClear,
    throwMcp = false,
    throwSession = false,
    throwSubscribe = false,
  } = options;
  const state = {
    mcp: null,
    contextHandler: null,
    subscribeTypes: null,
    subscribeSignal: null,
    loopEnded: false,
    pushSent: [],
    pushCleared: [],
    emit: null,
  };
  const ctx = {};
  if (withMcp) {
    ctx.mcp = {
      transform: async (editorCallback) => {
        if (throwMcp) {
          throw new Error("mcp transform failed");
        }
        const editor = {
          set: (name, config) => {
            state.mcp = { name, config };
          },
        };
        await editorCallback(editor);
      },
    };
  }
  if (withSession) {
    ctx.session = {
      hook: (name, handler) => {
        if (throwSession) {
          throw new Error("session hook failed");
        }
        if (name === "context") {
          state.contextHandler = handler;
        }
      },
    };
  }
  if (withSubscribe) {
    const queue = [];
    let wake = null;
    ctx.event = {
      subscribe: ({ types, signal }) => {
        if (throwSubscribe) {
          throw new Error("subscribe failed");
        }
        state.subscribeTypes = types;
        state.subscribeSignal = signal;
        return (async function* () {
          try {
            while (!signal?.aborted) {
              if (queue.length > 0) {
                yield queue.shift();
                continue;
              }
              await new Promise((resolve) => {
                wake = resolve;
                signal?.addEventListener("abort", () => resolve(), { once: true });
              });
            }
          } finally {
            state.loopEnded = true;
          }
        })();
      },
    };
    state.emit = (event) => {
      queue.push(event);
      if (wake) {
        const resolve = wake;
        wake = null;
        resolve();
      }
    };
  }
  if (pushSend || pushClear) {
    ctx.experimental = {
      push: {
        send: (payload) => {
          state.pushSent.push(payload);
          if (pushSend) {
            return pushSend(payload);
          }
          return undefined;
        },
        clear: (ids) => {
          state.pushCleared.push(ids);
          if (pushClear) {
            return pushClear(ids);
          }
          return undefined;
        },
      },
    };
  }
  return { ctx, state };
}

async function waitFor(predicate, timeoutMs = 3000) {
  const start = Date.now();
  while (!predicate()) {
    if (Date.now() - start > timeoutMs) {
      throw new Error("timed out waiting for condition");
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

const contextEvent = (sessionID) => ({ sessionID, system: [] });

test("registers the Peergent local MCP server with enabled: true", async () => {
  const { ctx, state } = makeCtx();
  const cleanup = await plugin.setup(ctx);
  expect(state.mcp).not.toBeNull();
  expect(state.mcp.name).toBe("peergent");
  expect(state.mcp.config.type).toBe("local");
  expect(state.mcp.config.enabled).toBe(true);
  expect("disabled" in state.mcp.config).toBe(false);
  expect(state.mcp.config.command.length).toBe(1);
  expect(realpathSync(state.mcp.config.command[0])).toBe(
    realpathSync(join(pluginDir, "mcp-wrapper.sh")),
  );
  expect(state.subscribeTypes).toEqual(["session.idle"]);
  cleanup();
});

test("context hook injects counts-only text, dedupes, refreshes after TTL, and clears on empty", async () => {
  const { ctx, state } = makeCtx();
  const cleanup = await plugin.setup(ctx);
  setSystemTime(new Date("2026-01-01T00:00:00Z"));
  resetLog();

  setMode("json");
  const first = contextEvent("s1");
  await state.contextHandler(first);
  expect(first.system).toEqual([{ type: "text", text: "COUNT_NOTICE_A" }]);
  const log = readLog();
  expect(log).toContain("--event Context");
  expect(log).toContain("--agent opencode");
  expect(log).toContain("PASS=unset");

  // Same session + same text inside TTL: no duplicate injection.
  const repeat = contextEvent("s1");
  await state.contextHandler(repeat);
  expect(repeat.system).toEqual([]);

  // Different session gets the same notice once.
  const other = contextEvent("s2");
  await state.contextHandler(other);
  expect(other.system).toEqual([{ type: "text", text: "COUNT_NOTICE_A" }]);

  // After 5 s TTL the cache refreshes and a changed notice is injected.
  setSystemTime(new Date("2026-01-01T00:00:06Z"));
  setMode("json2");
  const refreshed = contextEvent("s1");
  await state.contextHandler(refreshed);
  expect(refreshed.system).toEqual([{ type: "text", text: "COUNT_NOTICE_B" }]);

  // Empty notice clears the remembered session state and injects nothing.
  setSystemTime(new Date("2026-01-01T00:00:12Z"));
  setMode("empty");
  const cleared = contextEvent("s1");
  await state.contextHandler(cleared);
  expect(cleared.system).toEqual([]);

  // Later non-empty notice is injected again even if the text repeats.
  setSystemTime(new Date("2026-01-01T00:00:18Z"));
  setMode("json");
  const again = contextEvent("s1");
  await state.contextHandler(again);
  expect(again.system).toEqual([{ type: "text", text: "COUNT_NOTICE_A" }]);
  cleanup();
});

test("fail-open context hook: nonzero, invalid JSON, empty, and timeout never throw", async () => {
  for (const mode of ["nonzero", "badjson", "empty"]) {
    setMode(mode);
    const { ctx, state } = makeCtx();
    const cleanup = await plugin.setup(ctx);
    const event = contextEvent(`session-${mode}`);
    await state.contextHandler(event);
    expect(event.system).toEqual([]);
    cleanup();
  }

  setMode("slow");
  const { ctx, state } = makeCtx();
  const cleanup = await plugin.setup(ctx);
  const started = Date.now();
  const event = contextEvent("session-slow");
  await state.contextHandler(event);
  expect(event.system).toEqual([]);
  expect(Date.now() - started).toBeGreaterThanOrEqual(1900);
  cleanup();
}, 10000);

test("missing or non-string sessionID skips context injection and idle push", async () => {
  const { ctx, state } = makeCtx();
  const cleanup = await plugin.setup(ctx);
  setMode("json");
  resetLog();

  for (const event of [
    { system: [] },
    { sessionID: 5, system: [] },
    { sessionID: "", system: [] },
    { sessionID: "ok", system: "not-an-array" },
  ]) {
    await state.contextHandler(event);
  }
  expect(state.pushSent).toEqual([]);
  expect(state.pushCleared).toEqual([]);

  for (const event of [
    { type: "session.idle" },
    { type: "session.idle", sessionID: 42 },
    { type: "session.idle", properties: { sessionID: "" } },
  ]) {
    state.emit(event);
  }
  await new Promise((resolve) => setTimeout(resolve, 80));
  expect(state.pushSent).toEqual([]);
  expect(state.pushCleared).toEqual([]);
  expect(readLog()).not.toContain("--event Idle");
  cleanup();
});

test("idle events send and clear counts-only push notifications", async () => {
  const { ctx, state } = makeCtx({ pushSend: () => Promise.resolve(), pushClear: () => Promise.resolve() });
  const cleanup = await plugin.setup(ctx);
  setMode("json");
  resetLog();

  state.emit({ type: "session.idle", sessionID: "s1" });
  await waitFor(() => state.pushSent.length === 1);
  expect(state.pushSent[0]).toEqual({
    id: "peergent-pending-s1",
    sessionID: "s1",
    body: "HUMAN_STUB",
    attention: true,
  });
  expect(readLog()).toContain("--event Idle");
  expect(readLog()).toContain("PASS=unset");

  // properties/data fallbacks for session id extraction.
  state.emit({ type: "session.idle", properties: { sessionID: "s2" } });
  await waitFor(() => state.pushSent.length === 2);
  expect(state.pushSent[1].id).toBe("peergent-pending-s2");
  state.emit({ type: "session.idle", data: { sessionID: "s3" } });
  await waitFor(() => state.pushSent.length === 3);
  expect(state.pushSent[2].id).toBe("peergent-pending-s3");

  // Empty notice clears the pending push id.
  setMode("empty");
  state.emit({ type: "session.idle", sessionID: "s1" });
  await waitFor(() => state.pushCleared.length === 1);
  expect(state.pushCleared[0]).toEqual(["peergent-pending-s1"]);
  cleanup();
});

test("rejecting or throwing push APIs are caught without unhandled rejections", async () => {
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on("unhandledRejection", onUnhandled);
  try {
    const rejecting = makeCtx({
      pushSend: () => Promise.reject(new Error("push send rejected")),
      pushClear: () => Promise.reject(new Error("push clear rejected")),
    });
    const cleanupRejecting = await plugin.setup(rejecting.ctx);
    setMode("json");
    rejecting.state.emit({ type: "session.idle", sessionID: "r1" });
    await waitFor(() => rejecting.state.pushSent.length === 1);
    setMode("empty");
    rejecting.state.emit({ type: "session.idle", sessionID: "r1" });
    await waitFor(() => rejecting.state.pushCleared.length === 1);
    cleanupRejecting();

    const throwing = makeCtx({
      pushSend: () => {
        throw new Error("sync send failure");
      },
      pushClear: () => {
        throw new Error("sync clear failure");
      },
    });
    const cleanupThrowing = await plugin.setup(throwing.ctx);
    setMode("json");
    throwing.state.emit({ type: "session.idle", sessionID: "r2" });
    await waitFor(() => throwing.state.pushSent.length === 1);
    setMode("empty");
    throwing.state.emit({ type: "session.idle", sessionID: "r2" });
    await waitFor(() => throwing.state.pushCleared.length === 1);
    cleanupThrowing();

    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(unhandled).toEqual([]);
  } finally {
    process.off("unhandledRejection", onUnhandled);
  }
});

test("per-session cache is bounded (64), expires after 30 min, and clears on cleanup", async () => {
  const { ctx, state } = makeCtx();
  const cleanup = await plugin.setup(ctx);
  setSystemTime(new Date("2026-01-01T01:00:00Z"));
  setMode("json");

  for (let index = 0; index < 70; index += 1) {
    const event = contextEvent(`sess-${index}`);
    await state.contextHandler(event);
    expect(event.system).toEqual([{ type: "text", text: "COUNT_NOTICE_A" }]);
  }
  // Newest session is deduped; oldest was evicted by the 64-entry cap.
  const newest = contextEvent("sess-69");
  await state.contextHandler(newest);
  expect(newest.system).toEqual([]);
  const oldest = contextEvent("sess-0");
  await state.contextHandler(oldest);
  expect(oldest.system).toEqual([{ type: "text", text: "COUNT_NOTICE_A" }]);

  // 30-minute TTL evicts remembered sessions.
  setSystemTime(new Date("2026-01-01T01:31:00Z"));
  const expired = contextEvent("sess-69");
  await state.contextHandler(expired);
  expect(expired.system).toEqual([{ type: "text", text: "COUNT_NOTICE_A" }]);

  // Cleanup aborts the idle subscription and clears maps/caches.
  const signal = state.subscribeSignal;
  cleanup();
  expect(signal.aborted).toBe(true);
  await waitFor(() => state.loopEnded === true);

  const cleanup2 = await plugin.setup(ctx);
  setSystemTime(new Date("2026-01-01T01:32:00Z"));
  const afterCleanup = contextEvent("sess-69");
  await state.contextHandler(afterCleanup);
  expect(afterCleanup.system).toEqual([{ type: "text", text: "COUNT_NOTICE_A" }]);
  cleanup2();
});

test("missing ctx APIs and throwing registrations never break setup or cleanup", async () => {
  const empty = await plugin.setup({});
  expect(typeof empty).toBe("function");
  expect(() => empty()).not.toThrow();

  const broken = makeCtx({
    throwMcp: true,
    throwSession: true,
    throwSubscribe: true,
  });
  const cleanup = await plugin.setup(broken.ctx);
  expect(typeof cleanup).toBe("function");
  expect(broken.state.mcp).toBeNull();
  expect(broken.state.contextHandler).toBeNull();
  expect(() => cleanup()).not.toThrow();

  const noApis = makeCtx({
    withMcp: false,
    withSession: false,
    withSubscribe: false,
  });
  const cleanup2 = await plugin.setup(noApis.ctx);
  expect(typeof cleanup2).toBe("function");
  expect(() => cleanup2()).not.toThrow();
});
