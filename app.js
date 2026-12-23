import { createAgentRuntime } from "./lib/agent-runtime.js";
import {
  SAMPLE_ISO_0200,
  SAMPLE_ISO_0210,
  SAMPLE_LEDGER_CSV,
  SAMPLE_PIX,
  SAMPLE_PROMPTPAY,
  SAMPLE_SETTLEMENT_CSV,
  SAMPLE_VIETQR,
  buildSampleWebhookVector
} from "./lib/sample-vectors.js";

function byId(id) {
  return document.getElementById(id);
}

function renderAuditLog(container, entries) {
  const nodes = entries.map((entry) => {
    const card = document.createElement("article");
    card.className = "audit-item";

    const top = document.createElement("div");
    top.className = "audit-item-top";

    const title = document.createElement("span");
    title.className = "audit-tool";
    title.textContent = `${entry.id} • ${entry.tool}`;

    const badges = document.createElement("span");
    badges.className = entry.status === "ok" ? "audit-badges" : "audit-badges is-error";
    badges.textContent =
      `${entry.status.toUpperCase()} • schema=${entry.schemaValid ? "valid" : "invalid"} • ` +
      `${entry.latencyMs}ms • net=${entry.networkCalls}`;

    top.append(title, badges);

    const actor = document.createElement("div");
    actor.className = "audit-actor";
    actor.textContent = `Actor: ${entry.actor} • Proof: ${entry.privacyProof}`;

    const details = document.createElement("details");
    const summary = document.createElement("summary");
    summary.textContent = entry.error ? `Error: ${entry.error}` : "Inspect JSON input / output";

    const pre = document.createElement("pre");
    pre.className = "audit-pre";
    pre.textContent = JSON.stringify(
      {
        input: entry.input,
        output: entry.output,
        error: entry.error
      },
      null,
      2
    );

    details.append(summary, pre);
    card.append(top, actor, details);
    return card;
  });

  container.replaceChildren(...nodes);
}

async function init() {
  const auditListEl = byId("audit-log-list");
  const auditCountEl = byId("audit-count");
  const resultJsonEl = byId("tool-result-json");
  const resultMetaEl = byId("tool-result-meta");
  const webmcpPillEl = byId("pill-webmcp");
  const verdictEl = byId("playbook-verdict");

  const qrInput = byId("input-qr-payload");
  const isoInput = byId("input-iso-message");
  const ledgerInput = byId("input-csv-ledger");
  const settlementInput = byId("input-csv-settlement");
  const hmacPayloadInput = byId("input-hmac-payload");
  const hmacSecretInput = byId("input-hmac-secret");
  const hmacSigInput = byId("input-hmac-signature");
  const agentToolSelect = byId("select-agent-tool");
  const agentArgsInput = byId("input-agent-args");

  const runtime = createAgentRuntime({
    onAuditEntry: () => {
      const log = runtime.getAuditLog();
      auditCountEl.textContent = String(log.length);
      renderAuditLog(auditListEl, log);
    }
  });

  // Expose safe local runtime interface for browser agents & demos
  globalThis.__velaPayAgent = {
    listTools: runtime.listTools,
    dispatchToolCall: (name, args) => runtime.dispatchToolCall(name, args, { actor: "external-page-caller" }),
    getAuditLog: runtime.getAuditLog
  };

  // Register WebMCP tools if browser exposes document.modelContext or navigator.modelContext
  const webMcpStatus = await runtime.registerWebMcp(globalThis);
  if (webMcpStatus.supported) {
    webmcpPillEl.textContent = `WebMCP Active (${webMcpStatus.apiSurface}: ${webMcpStatus.registeredTools.length} tools)`;
    webmcpPillEl.classList.add("is-active");
  } else {
    webmcpPillEl.textContent = "WebMCP Polyfill Ready (In-Page Simulator)";
  }

  // Populate default vectors
  qrInput.value = SAMPLE_VIETQR;
  isoInput.value = SAMPLE_ISO_0200;
  ledgerInput.value = SAMPLE_LEDGER_CSV;
  settlementInput.value = SAMPLE_SETTLEMENT_CSV;

  const webhookSample = await buildSampleWebhookVector();
  hmacPayloadInput.value = webhookSample.payload;
  hmacSecretInput.value = webhookSample.secret;
  hmacSigInput.value = webhookSample.signature;

  function syncAgentArgsTemplate() {
    const selected = agentToolSelect.value;
    if (selected === "inspect_emvco_qr") {
      agentArgsInput.value = JSON.stringify({ payload: qrInput.value }, null, 2);
    } else if (selected === "decode_iso8583_bitmap") {
      agentArgsInput.value = JSON.stringify({ message: isoInput.value }, null, 2);
    } else if (selected === "reconcile_settlement_csv") {
      agentArgsInput.value = JSON.stringify(
        { ledgerCsv: ledgerInput.value, settlementCsv: settlementInput.value },
        null,
        2
      );
    } else if (selected === "verify_webhook_hmac") {
      agentArgsInput.value = JSON.stringify(
        {
          payload: hmacPayloadInput.value,
          secret: hmacSecretInput.value,
          signature: hmacSigInput.value
        },
        null,
        2
      );
    }
  }
  syncAgentArgsTemplate();

  function showToolEntry(entry) {
    resultMetaEl.textContent = `${entry.tool} • ${entry.status.toUpperCase()} • ${entry.latencyMs}ms • 0 net`;
    resultJsonEl.textContent = JSON.stringify(
      entry.status === "ok" ? entry.output : { error: entry.error, status: entry.status },
      null,
      2
    );
  }

  // Tab switching
  const tabButtons = Array.from(document.querySelectorAll(".tab-btn"));
  const tabPanes = Array.from(document.querySelectorAll(".tab-pane"));
  for (const btn of tabButtons) {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      for (const b of tabButtons) {
        const active = b.dataset.tab === target;
        b.classList.toggle("is-active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      }
      for (const p of tabPanes) {
        p.classList.toggle("is-active", p.id === `pane-${target}`);
      }
    });
  }

  // Preset buttons
  byId("btn-qr-vietqr").addEventListener("click", () => {
    qrInput.value = SAMPLE_VIETQR;
  });
  byId("btn-qr-promptpay").addEventListener("click", () => {
    qrInput.value = SAMPLE_PROMPTPAY;
  });
  byId("btn-qr-pix").addEventListener("click", () => {
    qrInput.value = SAMPLE_PIX;
  });
  byId("btn-qr-tamper").addEventListener("click", () => {
    const val = qrInput.value.trim();
    if (val.length >= 4) {
      const last = val.slice(-4);
      const flipped = last === "FFFF" ? "0000" : "FFFF";
      qrInput.value = `${val.slice(0, -4)}${flipped}`;
    }
  });

  byId("btn-iso-0200").addEventListener("click", () => {
    isoInput.value = SAMPLE_ISO_0200;
  });
  byId("btn-iso-0210").addEventListener("click", () => {
    isoInput.value = SAMPLE_ISO_0210;
  });

  byId("btn-csv-sample").addEventListener("click", () => {
    ledgerInput.value = SAMPLE_LEDGER_CSV;
    settlementInput.value = SAMPLE_SETTLEMENT_CSV;
  });

  byId("btn-hmac-valid").addEventListener("click", async () => {
    const vec = await buildSampleWebhookVector();
    hmacPayloadInput.value = vec.payload;
    hmacSecretInput.value = vec.secret;
    hmacSigInput.value = vec.signature;
  });
  byId("btn-hmac-tamper").addEventListener("click", () => {
    hmacPayloadInput.value = hmacPayloadInput.value.replace("250000", "999999");
  });

  // Direct tool buttons
  byId("btn-run-qr").addEventListener("click", async () => {
    showToolEntry(
      await runtime.dispatchToolCall("inspect_emvco_qr", { payload: qrInput.value }, { actor: "human-ui" })
    );
  });
  byId("btn-run-iso").addEventListener("click", async () => {
    showToolEntry(
      await runtime.dispatchToolCall("decode_iso8583_bitmap", { message: isoInput.value }, { actor: "human-ui" })
    );
  });
  byId("btn-run-csv").addEventListener("click", async () => {
    showToolEntry(
      await runtime.dispatchToolCall(
        "reconcile_settlement_csv",
        { ledgerCsv: ledgerInput.value, settlementCsv: settlementInput.value },
        { actor: "human-ui" }
      )
    );
  });
  byId("btn-run-hmac").addEventListener("click", async () => {
    showToolEntry(
      await runtime.dispatchToolCall(
        "verify_webhook_hmac",
        {
          payload: hmacPayloadInput.value,
          secret: hmacSecretInput.value,
          signature: hmacSigInput.value
        },
        { actor: "human-ui" }
      )
    );
  });

  // Agent simulator controls
  agentToolSelect.addEventListener("change", syncAgentArgsTemplate);

  byId("btn-dispatch-agent").addEventListener("click", async () => {
    let parsedArgs;
    try {
      parsedArgs = JSON.parse(agentArgsInput.value);
    } catch (err) {
      resultMetaEl.textContent = "Agent JSON Parse Error";
      resultJsonEl.textContent = JSON.stringify({ error: err.message }, null, 2);
      return;
    }
    const entry = await runtime.dispatchToolCall(agentToolSelect.value, parsedArgs, {
      actor: "agent-simulator-manual"
    });
    showToolEntry(entry);
  });

  async function runPlaybook(id) {
    const result = await runtime.runAgentPlaybook(id, {
      qrPayload: qrInput.value,
      isoMessage: isoInput.value,
      ledgerCsv: ledgerInput.value,
      settlementCsv: settlementInput.value,
      webhookPayload: hmacPayloadInput.value,
      webhookSecret: hmacSecretInput.value,
      webhookSignature: hmacSigInput.value
    });
    verdictEl.textContent =
      `[${result.frontAgent}] ${result.stepsExecuted} steps in ${result.totalLatencyMs}ms ` +
      `(0 network calls) -> ${result.verdict.summary}`;
    resultMetaEl.textContent = `Playbook ${id} • ${result.totalLatencyMs}ms • 0 net`;
    resultJsonEl.textContent = JSON.stringify(result, null, 2);
  }

  byId("btn-playbook-full").addEventListener("click", () => runPlaybook("full_merchant_audit"));
  byId("btn-playbook-quick").addEventListener("click", () => runPlaybook("qr_and_webhook_check"));

  byId("btn-clear-audit").addEventListener("click", () => {
    runtime.clearAuditLog();
    auditCountEl.textContent = "0";
    renderAuditLog(auditListEl, []);
  });

  byId("btn-export-audit").addEventListener("click", () => {
    const payload = JSON.stringify(
      {
        exportedAt: new Date().toISOString(),
        privacyGuarantee: "zero-network-client-only",
        entries: runtime.getAuditLog()
      },
      null,
      2
    );
    const blob = new Blob([payload], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "vela-payagent-audit-log.json";
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  });
}

init();
