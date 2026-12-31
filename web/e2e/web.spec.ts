import AxeBuilder from "@axe-core/playwright";
import { execFileSync, spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { chromium, expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";

const repoRoot = path.resolve(process.cwd(), "..");
const ptyScript = path.resolve(process.cwd(), "e2e/pty_spawn.py");
const assetsDir = path.resolve(repoRoot, "docs/assets");
const passphrase = "peergent-web-e2e-passphrase";

function binaryPath(): string {
  const configured = process.env.PEERGENT_BIN;
  const candidate = configured
    ? path.isAbsolute(configured)
      ? configured
      : path.resolve(repoRoot, configured)
    : path.resolve(repoRoot, "target/debug/peergent");
  if (!fs.existsSync(candidate)) {
    throw new Error(`peergent binary not found at ${candidate}; set PEERGENT_BIN or run cargo build -p peergent-cli`);
  }
  return candidate;
}

function cliEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, PEERGENT_PASSPHRASE: passphrase };
  for (const key of Object.keys(env)) {
    if (
      key.startsWith("PEERGENT_REVIEWER_") ||
      key.startsWith("PEERGENT_BROKER_") ||
      key.startsWith("PEERGENT_ACP_") ||
      key.startsWith("PEERGENT_POSTBOX_") ||
      key === "PEERGENT_AUTO_DRAFT" ||
      key === "PEERGENT_DATA_DIR"
    ) {
      delete env[key];
    }
  }
  return env;
}

function initIdentity(dataDir: string, name: string) {
  execFileSync(binaryPath(), ["--no-iroh", "--data-dir", dataDir, "init", "--name", name], {
    env: cliEnv(),
    stdio: "pipe",
  });
}

function parseBootstrapUrl(pairingUrl: string): string {
  return pairingUrl;
}

interface RunningWeb {
  child: ChildProcessWithoutNullStreams;
  bootstrapUrl: string;
  origin: string;
  stop: () => Promise<void>;
}

async function startWeb(dataDir: string): Promise<RunningWeb> {
  const child = spawn(
    "python3",
    [ptyScript, "--", binaryPath(), "--no-iroh", "--data-dir", dataDir, "web", "--bind", "127.0.0.1:0"],
    { env: cliEnv(), stdio: ["pipe", "pipe", "pipe"] },
  );
  let stderr = "";
  child.stderr.on("data", (chunk) => {
    stderr += String(chunk);
  });
  const bootstrapUrl = await new Promise<string>((resolve, reject) => {
    const rl = readline.createInterface({ input: child.stdout });
    const timer = setTimeout(() => {
      rl.close();
      reject(new Error(`timed out waiting for peergent web bootstrap URL; stderr: ${stderr}`));
    }, 30_000);
    rl.on("line", (line) => {
      if (line.startsWith("BOOTSTRAP_URL=")) {
        clearTimeout(timer);
        rl.close();
        resolve(parseBootstrapUrl(line.slice("BOOTSTRAP_URL=".length).trim()));
      }
    });
    child.once("exit", (code, signal) => {
      clearTimeout(timer);
      rl.close();
      reject(new Error(`peergent web exited early (code=${code}, signal=${signal}); stderr: ${stderr}`));
    });
  });
  const origin = new URL(bootstrapUrl).origin;
  const stop = async () => {
    if (child.exitCode !== null) return;
    await new Promise<void>((resolve) => {
      const killTimer = setTimeout(() => {
        child.kill("SIGKILL");
      }, 6_000);
      child.once("exit", () => {
        clearTimeout(killTimer);
        resolve();
      });
      child.kill("SIGINT");
    });
  };
  return { child, bootstrapUrl, origin, stop };
}

interface PageGuard {
  consoleErrors: string[];
  pageErrors: string[];
  externalRequests: string[];
  cspViolations: string[];
  sseStreams: string[];
}

async function guardPage(page: Page, guard: PageGuard, allowedHosts: Set<string>) {
  page.on("console", (message) => {
    if (message.type() === "error") guard.consoleErrors.push(`${page.url()} :: ${message.text()}`);
  });
  page.on("pageerror", (error) => guard.pageErrors.push(`${page.url()} :: ${error.message}`));
  page.on("request", (request) => {
    const url = request.url();
    if (!url.startsWith("http://") && !url.startsWith("https://")) return;
    try {
      const host = new URL(url).hostname;
      if (!allowedHosts.has(host)) guard.externalRequests.push(url);
    } catch {
      guard.externalRequests.push(url);
    }
  });
  page.on("response", (response) => {
    try {
      const url = new URL(response.url());
      if (url.pathname === "/api/events" && response.status() === 200) {
        guard.sseStreams.push(response.url());
      }
    } catch {
      // Ignore non-URL responses.
    }
  });
  // Forward CSP violations to Node so they survive page navigations (an in-page
  // array would be reset by every reload).
  await page
    .exposeFunction("__peergentReportCspViolation", (entry: string) => {
      guard.cspViolations.push(`${page.url()} :: ${entry}`);
    })
    .catch(() => undefined);
  await page.addInitScript(() => {
    window.addEventListener("securitypolicyviolation", (event) => {
      const report = (
        window as unknown as { __peergentReportCspViolation?: (entry: string) => void }
      ).__peergentReportCspViolation;
      if (typeof report === "function") {
        report(`${event.violatedDirective} ${event.blockedURI}`.trim());
      }
    });
  });
}

async function bootstrapPage(context: BrowserContext, guard: PageGuard, bootstrapUrl: string): Promise<Page> {
  const page = await context.newPage();
  await guardPage(page, guard, new Set(["127.0.0.1", "localhost", "::1"]));
  await page.goto(bootstrapUrl, { waitUntil: "domcontentloaded" });
  await expect(page.getByRole("heading", { name: "Connections", exact: true })).toBeVisible({ timeout: 20_000 });
  // Real embedded UI marker (never fallback HTML).
  await expect(page.locator("body")).toHaveAttribute("data-peergent-ui", "1");
  await expect(page.locator("[data-peergent-fallback]")).toHaveCount(0);
  await expect(page).not.toHaveURL(/#bootstrap=/);
  return page;
}

async function assertAxeClean(page: Page, label: string) {
  const results = await new AxeBuilder({ page }).analyze();
  const blocking = results.violations
    .filter((violation) => violation.impact === "serious" || violation.impact === "critical")
    .map((violation) => ({
      id: violation.id,
      impact: violation.impact,
      help: violation.help,
      nodes: violation.nodes.map((node) => ({ target: node.target.join(" "), summary: node.failureSummary })),
    }));
  if (blocking.length > 0) {
    throw new Error(`axe serious/critical violations on ${label}:\n${JSON.stringify(blocking, null, 2)}`);
  }
}

test("pair, confirm a rule, approve a held draft, verify transcript/audit, screenshots, and a11y", async () => {
  test.setTimeout(180_000);
  const binary = binaryPath();
  expect(fs.existsSync(path.join(repoRoot, "web/dist/index.html"))).toBe(true);
  fs.mkdirSync(assetsDir, { recursive: true });

  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "peergent-web-e2e-"));
  const aliceDir = path.join(tempRoot, "alice");
  const bobDir = path.join(tempRoot, "bob");
  initIdentity(aliceDir, "Alice");
  initIdentity(bobDir, "Bob");

  const aliceWeb = await startWeb(aliceDir);
  const bobWeb = await startWeb(bobDir);
  let browser: Browser | null = null;
  const guard: PageGuard = {
    consoleErrors: [],
    pageErrors: [],
    externalRequests: [],
    cspViolations: [],
    sseStreams: [],
  };
  try {
    browser = await chromium.launch({ headless: true });
    const aliceContext = await browser.newContext({ viewport: { width: 1440, height: 960 }, colorScheme: "light" });
    const bobContext = await browser.newContext({ viewport: { width: 1440, height: 960 }, colorScheme: "light" });

    // 1. Bootstrap both web sessions via their one-time URL fragments.
    const alicePage = await bootstrapPage(aliceContext, guard, aliceWeb.bootstrapUrl);
    const bobPage = await bootstrapPage(bobContext, guard, bobWeb.bootstrapUrl);

    // 2. Alice hosts an invite; Bob joins; both confirm SAS in protocol order (joiner first).
    await alicePage.getByRole("link", { name: "New connection" }).first().click();
    await expect(alicePage.getByRole("heading", { name: "New connection", exact: true })).toBeVisible();
    await alicePage.getByRole("button", { name: "Create invite" }).click();
    const inviteField = alicePage.getByLabel("Invite link", { exact: true });
    await expect(inviteField).toBeVisible();
    await expect(alicePage.getByText("Share this invite link")).toBeVisible();
    await expect(alicePage.getByText("Bearer secret")).toBeVisible();
    await expect(alicePage.locator("canvas, svg[role='img']").first()).toBeVisible();
    const inviteLink = await inviteField.inputValue();
    expect(inviteLink.startsWith("peergent://pair#")).toBe(true);

    await bobPage.goto(`${bobWeb.origin}/connect`);
    await expect(bobPage.getByRole("heading", { name: "New connection", exact: true })).toBeVisible();
    await bobPage.getByRole("tab", { name: "Join an invite" }).click();
    await bobPage.getByLabel("Invite link or code").fill(inviteLink);
    await bobPage.getByRole("button", { name: "Join invite" }).click();
    const bobConfirm = bobPage.getByRole("button", { name: "Confirm & connect" });
    await expect(bobConfirm).toBeVisible({ timeout: 20_000 });
    await expect(bobPage.getByText("Confirm the inviter")).toBeVisible();
    await bobConfirm.click();

    const aliceConfirm = alicePage.getByRole("button", { name: "Confirm & connect" });
    await expect(aliceConfirm).toBeVisible({ timeout: 20_000 });
    await expect(alicePage.getByText("Confirm the peer who joined")).toBeVisible();
    await aliceConfirm.click();

    await expect(alicePage.getByText("Paired with Bob")).toBeVisible({ timeout: 20_000 });
    await expect(bobPage.getByText("Paired with Alice")).toBeVisible({ timeout: 20_000 });

    // Both sides show the paired connection with its durable inbound listener.
    await alicePage.getByRole("link", { name: "Open connection" }).click();
    await expect(alicePage.getByRole("heading", { name: "Bob" })).toBeVisible();
    await expect(alicePage.getByText("Inbound listener active").first()).toBeVisible();
    const alicePeerUrl = alicePage.url();
    const bobPeerId = new URL(alicePeerUrl).pathname.split("/").pop()!;
    expect(bobPeerId.startsWith("prg_")).toBe(true);

    await bobPage.getByRole("link", { name: "Open connection" }).click();
    await expect(bobPage.getByRole("heading", { name: "Alice" })).toBeVisible();
    await expect(bobPage.getByText("Inbound listener active").first()).toBeVisible();
    const bobPeerIdFromUrl = new URL(bobPage.url()).pathname.split("/").pop()!;
    expect(bobPeerIdFromUrl.startsWith("prg_")).toBe(true);
    const aliceAgentId = await (async () => {
      const output = execFileSync(binary, ["--no-iroh", "--data-dir", aliceDir, "status"], {
        env: cliEnv(),
        encoding: "utf8",
      });
      return (JSON.parse(output) as { agent_id: string }).agent_id;
    })();
    expect(bobPeerIdFromUrl).toBe(aliceAgentId);
    expect(bobPeerId).not.toBe(aliceAgentId);

    // 3. Alice authors a rule preview and confirms it with a typed confirmation in the hash-pinned modal.
    await alicePage.getByRole("tab", { name: "Settings" }).click();
    await expect(alicePage.getByRole("heading", { name: /Permissions & rules/ })).toBeVisible();
    const authorBox = alicePage.getByLabel("Describe what this connection may share");
    await authorBox.fill("Allow messages for 1 day");
    await alicePage.getByRole("button", { name: "Preview rule" }).click();
    await expect(alicePage.getByText("Pending previews (1)")).toBeVisible();
    await alicePage.getByRole("button", { name: /^Confirm rule/ }).first().click();
    const confirmDialog = alicePage.getByRole("dialog");
    await expect(confirmDialog.getByText("Confirm this rule preview?")).toBeVisible();
    await expect(confirmDialog.getByText("sha256:", { exact: false })).toBeVisible();
    await confirmDialog.getByLabel(/Type your confirmation/).fill("Yes, confirm this rule");
    await confirmDialog.getByRole("button", { name: "Confirm rule", exact: true }).click();
    await expect(alicePage.getByText("Rule confirmed and active.")).toBeVisible({ timeout: 15_000 });
    await expect(alicePage.getByText("Active rules (1)")).toBeVisible();
    await expect(alicePage.getByText("Rule history")).toBeVisible();
    await assertAxeClean(alicePage, "Rule settings light");
    await alicePage.screenshot({ path: path.join(assetsDir, "web-rule-settings-light.png"), fullPage: true });

    // 4. Alice stays on the Conversation tab (no reload). Bob sends a draft via CLI (WAL) -> held locally on Bob.
    await alicePage.getByRole("tab", { name: "Conversation" }).click();
    await expect(alicePage.getByRole("heading", { name: "Transcript", exact: true })).toBeVisible();
    await expect(alicePage.getByText("No messages yet")).toBeVisible();
    // Both open pages are truly Live over SSE (not the 10 s fallback polling path).
    await expect(alicePage.getByText("Live", { exact: true }).first()).toBeVisible();
    await expect(bobPage.getByText("Live", { exact: true }).first()).toBeVisible();

    // Bob keeps his conversation open in the same context; a second Bob tab handles Approvals.
    await expect(bobPage.getByRole("heading", { name: "Transcript", exact: true })).toBeVisible();
    const bobApprovalsPage = await bobContext.newPage();
    await guardPage(bobApprovalsPage, guard, new Set(["127.0.0.1", "localhost", "::1"]));
    await bobApprovalsPage.goto(`${bobWeb.origin}/approvals`);

    const outboundText = "Hi Alice - please confirm the quarterly plan before Friday.";
    // MCP host-agent draft submission is untrusted free text, so it is always
    // held for human approval (local CLI `send` now requires a TTY and sends directly).
    const mcpInput = [
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: {},
          clientInfo: { name: "peergent-e2e", version: "1" },
        },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "peergent_send_draft",
          arguments: { peer: aliceAgentId, text: outboundText },
        },
      }),
    ].join("\n") + "\n";
    const mcpOutput = execFileSync(
      binary,
      ["--no-iroh", "--data-dir", bobDir, "mcp"],
      { env: cliEnv(), input: mcpInput, encoding: "utf8" },
    );
    const mcpResponses = mcpOutput
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => JSON.parse(line) as { id?: number; result?: { content?: Array<{ text?: string }> } });
    const draftResponse = mcpResponses.find((entry) => entry.id === 2);
    const draftText = draftResponse?.result?.content?.[0]?.text ?? "";
    const sendJson = JSON.parse(draftText) as { status?: string; approval_id?: string };
    expect(sendJson.status).toBe("held");
    expect(sendJson.approval_id).toBeTruthy();

    await expect(bobApprovalsPage.getByRole("heading", { name: "Approvals", exact: true })).toBeVisible();
    await expect(bobApprovalsPage.getByText(outboundText).first()).toBeVisible({ timeout: 15_000 });
    await expect(bobApprovalsPage.getByText("PENDING", { exact: true })).toBeVisible();
    await expect(bobApprovalsPage.getByText("sha256:", { exact: false }).first()).toBeVisible();
    await assertAxeClean(bobApprovalsPage, "Approvals light");
    await bobApprovalsPage.screenshot({ path: path.join(assetsDir, "web-approvals-light.png"), fullPage: true });

    // Bob approves the exact displayed draft through one confirmation AlertDialog (no citation/reply text).
    await expect(bobApprovalsPage.getByLabel(/Approval reply/)).toHaveCount(0);
    await bobApprovalsPage.getByRole("button", { name: /Approve & send/ }).click();
    const approveDialog = bobApprovalsPage.getByRole("alertdialog");
    await expect(approveDialog.getByText("Approve and deliver this exact draft?")).toBeVisible();
    await expect(approveDialog.getByText(outboundText)).toBeVisible();
    await approveDialog.getByRole("button", { name: "Approve & send", exact: true }).click();
    await expect(bobApprovalsPage.getByText("Draft sent.")).toBeVisible({ timeout: 20_000 });

    // Alice receives the inbound message via live SSE without reloading her open Conversation tab.
    const aliceInbound = alicePage.getByRole("article", { name: "Untrusted inbound message" });
    await expect(aliceInbound).toBeVisible({ timeout: 20_000 });
    await expect(aliceInbound.getByText("UNTRUSTED · PEER")).toBeVisible();
    await expect(aliceInbound.getByText(outboundText)).toBeVisible();
    await expect(alicePage.getByText("No messages yet")).toHaveCount(0);
    // Still Live at delivery time: the fallback polling timer only runs while Reconnecting.
    await expect(alicePage.getByText("Live", { exact: true }).first()).toBeVisible();
    await alicePage.screenshot({ path: path.join(assetsDir, "web-connection-transcript-light.png"), fullPage: true });

    // Bob's open Conversation tab also updates live with the SENT outbound message.
    const bobOutbound = bobPage.getByRole("article", { name: "Outbound message" });
    await expect(bobOutbound).toBeVisible({ timeout: 20_000 });
    await expect(bobOutbound.getByText("SENT")).toBeVisible();
    await expect(bobOutbound.getByText(outboundText)).toBeVisible();
    await expect(bobPage.getByText("Live", { exact: true }).first()).toBeVisible();

    // 5. Audit page shows humanized events and verifies the hash chain.
    await bobApprovalsPage.goto(`${bobWeb.origin}/audit`);
    await expect(bobApprovalsPage.getByRole("heading", { name: "Activity", exact: true })).toBeVisible();
    const auditRegion = bobApprovalsPage.getByRole("region", { name: "Audit entries" });
    await expect(auditRegion).toBeVisible({ timeout: 15_000 });
    await expect(auditRegion.getByText(/Held draft approved by human/)).toBeVisible();
    await expect(auditRegion.getByText(/Draft held for human approval/)).toBeVisible();
    await expect(bobApprovalsPage.getByLabel("Limit")).toHaveValue("100");
    await bobApprovalsPage.getByRole("button", { name: "Verify audit chain" }).click();
    await expect(bobApprovalsPage.getByText("Audit chain verified")).toBeVisible({ timeout: 15_000 });
    await expect(bobApprovalsPage.getByText(/form a valid hash chain/)).toBeVisible();
    await assertAxeClean(bobApprovalsPage, "Activity light");
    await bobApprovalsPage.screenshot({ path: path.join(assetsDir, "web-audit-light.png"), fullPage: true });

    // Expand the newest audit row to verify raw detail JSON renders.
    const firstRow = auditRegion.getByRole("listitem").first();
    await firstRow.getByRole("button", { name: /Show details/ }).click();
    await expect(firstRow.getByText("Detail JSON")).toBeVisible();
    await expect(firstRow.getByText("Prev hash")).toBeVisible();

    // Quick replies page renders, lists connections, and is accessible.
    await bobApprovalsPage.goto(`${bobWeb.origin}/templates`);
    await expect(bobApprovalsPage.getByRole("heading", { name: "Quick replies", exact: true })).toBeVisible();
    await expect(bobApprovalsPage.getByText("How quick replies work")).toBeVisible();
    await expect(bobApprovalsPage.getByRole("heading", { name: "Alice", exact: true }).first()).toBeVisible({
      timeout: 15_000,
    });
    await assertAxeClean(bobApprovalsPage, "Quick replies light");

    // 6. Connections overview light/dark/mobile + a11y.
    await alicePage.goto(`${aliceWeb.origin}/`);
    await expect(alicePage.getByRole("heading", { name: "Connections", exact: true })).toBeVisible();
    await expect(alicePage.locator("#main-content").getByText("Bob").first()).toBeVisible();
    await expect(alicePage.locator("#main-content").getByText("Inbound listener active").first()).toBeVisible();
    await assertAxeClean(alicePage, "Connections light");
    await alicePage.screenshot({ path: path.join(assetsDir, "web-connections-light.png"), fullPage: true });

    const themeButton = alicePage.locator('button[aria-label^="Theme:"]').first();
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const isDark = await alicePage.evaluate(() => document.documentElement.classList.contains("dark"));
      if (isDark) break;
      await themeButton.click();
      await alicePage.waitForTimeout(150);
    }
    expect(await alicePage.evaluate(() => document.documentElement.classList.contains("dark"))).toBe(true);

    await alicePage.goto(`${aliceWeb.origin}/connections/${encodeURIComponent(bobPeerId)}?tab=conversation`);
    await expect(alicePage.getByRole("heading", { name: "Transcript", exact: true })).toBeVisible();
    await expect(alicePage.getByRole("article", { name: "Untrusted inbound message" })).toBeVisible();
    await assertAxeClean(alicePage, "Connection transcript dark");
    await alicePage.screenshot({ path: path.join(assetsDir, "web-transcript-dark.png"), fullPage: true });

    await alicePage.setViewportSize({ width: 390, height: 844 });
    await alicePage.goto(`${aliceWeb.origin}/`);
    await expect(alicePage.getByRole("heading", { name: "Connections", exact: true })).toBeVisible();
    await expect(alicePage.locator("#main-content").getByText("Bob").first()).toBeVisible();
    await assertAxeClean(alicePage, "Connections mobile dark");
    await alicePage.screenshot({ path: path.join(assetsDir, "web-connections-mobile.png"), fullPage: true });

    // 7. No CSP violations across every navigation, no console/page errors, no
    // external requests, and real SSE streams were opened for both origins.
    expect(guard.sseStreams.some((url) => url.startsWith(aliceWeb.origin))).toBe(true);
    expect(guard.sseStreams.some((url) => url.startsWith(bobWeb.origin))).toBe(true);
    expect(guard.cspViolations).toEqual([]);
    expect(guard.pageErrors).toEqual([]);
    expect(guard.consoleErrors).toEqual([]);
    expect(guard.externalRequests).toEqual([]);
  } finally {
    if (browser) await browser.close().catch(() => undefined);
    await Promise.allSettled([aliceWeb.stop(), bobWeb.stop()]);
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});
