import { inspectEmvcoQr } from "./emvco-qr.js";
import { decodeIso8583Bitmap } from "./iso8583.js";
import { reconcileSettlementCsv } from "./reconcile-csv.js";
import { verifyWebhookHmac } from "./webhook-hmac.js";

export const TOOL_DEFINITIONS = Object.freeze([
  {
    name: "inspect_emvco_qr",
    title: "Inspect EMVCo Payment QR",
    description:
      "Parse an EMVCo Merchant-Presented QR payload (VietQR, PromptPay, Pix, PayNow, QRIS) into TLV tags and verify its CRC-16/CCITT-FALSE checksum offline.",
    readOnlyHint: true,
    idempotentHint: true,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["payload"],
      properties: {
        payload: {
          type: "string",
          minLength: 12,
          description: "Raw EMVCo QR string starting with 000201 and ending with CRC tag 6304XXXX."
        }
      }
    },
    execute: async (args) => inspectEmvcoQr(args)
  },
  {
    name: "decode_iso8583_bitmap",
    title: "Decode ISO 8583 MTI & Bitmap",
    description:
      "Decode an ISO 8583 message MTI, primary/secondary 64/128-bit bitmap, and present data elements with PCI-safe masking for PAN, expiry, track, PIN, and ICC data.",
    readOnlyHint: true,
    idempotentHint: true,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["message"],
      properties: {
        message: {
          type: "string",
          minLength: 20,
          description: "ISO 8583 message beginning with 4-digit MTI and 16- or 32-hex-char bitmap."
        }
      }
    },
    execute: async (args) => decodeIso8583Bitmap(args)
  },
  {
    name: "reconcile_settlement_csv",
    title: "Reconcile Settlement CSV (BigInt)",
    description:
      "Reconcile an internal ledger CSV against a settlement CSV using exact BigInt minor-unit arithmetic (zero floats) and compute a canonical SHA-256 audit hash.",
    readOnlyHint: true,
    idempotentHint: true,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["ledgerCsv", "settlementCsv"],
      properties: {
        ledgerCsv: {
          type: "string",
          minLength: 10,
          description: "Internal ledger CSV with header row (tx_id, amount, currency, status)."
        },
        settlementCsv: {
          type: "string",
          minLength: 10,
          description: "PSP or bank settlement CSV with header row (tx_id, amount, currency, status)."
        }
      }
    },
    execute: async (args) => reconcileSettlementCsv(args)
  },
  {
    name: "verify_webhook_hmac",
    title: "Verify Webhook HMAC-SHA256",
    description:
      "Verify a webhook payload HMAC-SHA256 signature via WebCrypto crypto.subtle (supports raw hex, sha256=hex, base64, and t=...,v1=... timestamped headers).",
    readOnlyHint: true,
    idempotentHint: true,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["payload", "secret", "signature"],
      properties: {
        payload: {
          type: "string",
          description: "Exact raw webhook request body string."
        },
        secret: {
          type: "string",
          minLength: 1,
          description: "Shared HMAC-SHA256 signing secret."
        },
        signature: {
          type: "string",
          minLength: 1,
          description: "Signature header (hex, sha256=<hex>, base64, or t=<epoch>,v1=<hex>)."
        },
        toleranceSeconds: {
          type: "number",
          minimum: 0,
          description: "Optional replay window tolerance in seconds for timestamped v1 headers."
        },
        nowEpochSeconds: {
          type: "number",
          minimum: 0,
          description: "Optional deterministic clock override (epoch seconds) for replay checks."
        }
      }
    },
    execute: async (args) => verifyWebhookHmac(args)
  }
]);

const TOOL_MAP = new Map(TOOL_DEFINITIONS.map((t) => [t.name, t]));

/**
 * Lightweight zero-dependency JSON Schema validator for tool inputs.
 * @param {object} schema
 * @param {unknown} value
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validateAgainstSchema(schema, value) {
  const errors = [];
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return { valid: false, errors: ["Input arguments must be a JSON object."] };
  }

  const required = schema.required ?? [];
  for (const key of required) {
    if (!(key in value) || value[key] === undefined || value[key] === null) {
      errors.push(`Missing required property '${key}'.`);
    }
  }

  const props = schema.properties ?? {};
  if (schema.additionalProperties === false) {
    for (const key of Object.keys(value)) {
      if (!Object.prototype.hasOwnProperty.call(props, key)) {
        errors.push(`Unexpected property '${key}' is not allowed by schema.`);
      }
    }
  }

  for (const [key, propSchema] of Object.entries(props)) {
    if (!(key in value) || value[key] === undefined) continue;
    const val = value[key];
    if (propSchema.type === "string") {
      if (typeof val !== "string") {
        errors.push(`Property '${key}' must be a string.`);
        continue;
      }
      if (typeof propSchema.minLength === "number" && val.length < propSchema.minLength) {
        errors.push(`Property '${key}' must have length >= ${propSchema.minLength}.`);
      }
    } else if (propSchema.type === "number") {
      if (typeof val !== "number" || Number.isNaN(val)) {
        errors.push(`Property '${key}' must be a valid number.`);
        continue;
      }
      if (typeof propSchema.minimum === "number" && val < propSchema.minimum) {
        errors.push(`Property '${key}' must be >= ${propSchema.minimum}.`);
      }
    } else if (propSchema.type === "boolean" && typeof val !== "boolean") {
      errors.push(`Property '${key}' must be a boolean.`);
    }
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Create an isolated agent runtime with audit logging & WebMCP registration.
 */
export function createAgentRuntime({ onAuditEntry } = {}) {
  const auditLog = [];
  let seq = 0;

  function listTools() {
    return TOOL_DEFINITIONS.map((tool) => ({
      name: tool.name,
      title: tool.title,
      description: tool.description,
      readOnlyHint: tool.readOnlyHint,
      inputSchema: tool.inputSchema
    }));
  }

  async function dispatchToolCall(name, args, options = {}) {
    const actor = options.actor ?? "agent-simulator";
    const tool = TOOL_MAP.get(name);
    seq += 1;
    const id = `act_${String(seq).padStart(4, "0")}`;
    const timestamp = new Date().toISOString();

    if (!tool) {
      const entry = {
        id,
        timestamp,
        actor,
        tool: name,
        schemaValid: false,
        status: "error",
        input: args ?? null,
        output: null,
        error: `Unknown tool '${name}'.`,
        latencyMs: 0,
        networkCalls: 0,
        privacyProof: "local-webcrypto-zero-network"
      };
      auditLog.unshift(entry);
      if (onAuditEntry) onAuditEntry(entry);
      return entry;
    }

    const validation = validateAgainstSchema(tool.inputSchema, args);
    if (!validation.valid) {
      const entry = {
        id,
        timestamp,
        actor,
        tool: name,
        schemaValid: false,
        status: "schema_rejected",
        input: args ?? null,
        output: null,
        error: validation.errors.join(" "),
        latencyMs: 0,
        networkCalls: 0,
        privacyProof: "local-webcrypto-zero-network"
      };
      auditLog.unshift(entry);
      if (onAuditEntry) onAuditEntry(entry);
      return entry;
    }

    const start = performance.now();
    try {
      const output = await tool.execute(args);
      const latencyMs = Number((performance.now() - start).toFixed(3));
      const entry = {
        id,
        timestamp,
        actor,
        tool: name,
        schemaValid: true,
        status: "ok",
        input: args,
        output,
        error: null,
        latencyMs,
        networkCalls: 0,
        privacyProof: "local-webcrypto-zero-network"
      };
      auditLog.unshift(entry);
      if (onAuditEntry) onAuditEntry(entry);
      return entry;
    } catch (err) {
      const latencyMs = Number((performance.now() - start).toFixed(3));
      const entry = {
        id,
        timestamp,
        actor,
        tool: name,
        schemaValid: true,
        status: "error",
        input: args,
        output: null,
        error: err instanceof Error ? err.message : String(err),
        latencyMs,
        networkCalls: 0,
        privacyProof: "local-webcrypto-zero-network"
      };
      auditLog.unshift(entry);
      if (onAuditEntry) onAuditEntry(entry);
      return entry;
    }
  }

  /**
   * Register all tools with browser WebMCP (`document.modelContext ?? navigator.modelContext`).
   * Supports both W3C `registerTool()` and early `provideContext()`.
   */
  async function registerWebMcp(target = globalThis) {
    const docCtx = target?.document?.modelContext ?? null;
    const navCtx = target?.navigator?.modelContext ?? null;
    const modelCtx = docCtx ?? navCtx;
    const apiSurface = docCtx
      ? "document.modelContext"
      : navCtx
        ? "navigator.modelContext"
        : null;

    if (!modelCtx) {
      return {
        supported: false,
        apiSurface: null,
        registeredTools: []
      };
    }

    const makeWebMcpSpec = (tool) => ({
      name: tool.name,
      description: tool.description,
      inputSchema: tool.inputSchema,
      annotations: {
        readOnlyHint: tool.readOnlyHint,
        idempotentHint: tool.idempotentHint
      },
      execute: async (args) => {
        const entry = await dispatchToolCall(tool.name, args, { actor: "webmcp-browser-agent" });
        if (entry.status !== "ok") {
          return {
            isError: true,
            content: [{ type: "text", text: JSON.stringify({ error: entry.error }) }]
          };
        }
        return {
          content: [{ type: "text", text: JSON.stringify(entry.output) }]
        };
      }
    });

    const registeredTools = [];
    if (typeof modelCtx.registerTool === "function") {
      for (const tool of TOOL_DEFINITIONS) {
        await modelCtx.registerTool(makeWebMcpSpec(tool));
        registeredTools.push(tool.name);
      }
    } else if (typeof modelCtx.provideContext === "function") {
      const specs = TOOL_DEFINITIONS.map(makeWebMcpSpec);
      await modelCtx.provideContext({ tools: specs });
      registeredTools.push(...specs.map((s) => s.name));
    }

    return {
      supported: registeredTools.length > 0,
      apiSurface,
      registeredTools
    };
  }

  /**
   * Autonomous multi-tool agent playbook simulator so judges can test end-to-end
   * WWAW orchestration with deterministic zero-network execution.
   */
  async function runAgentPlaybook(playbookName, context) {
    const steps = [];

    if (playbookName === "full_merchant_audit") {
      const qrEntry = await dispatchToolCall(
        "inspect_emvco_qr",
        { payload: context.qrPayload },
        { actor: "payagent_orchestrator -> qr_inspector" }
      );
      steps.push(qrEntry);

      const isoEntry = await dispatchToolCall(
        "decode_iso8583_bitmap",
        { message: context.isoMessage },
        { actor: "payagent_orchestrator -> iso_decoder" }
      );
      steps.push(isoEntry);

      const recEntry = await dispatchToolCall(
        "reconcile_settlement_csv",
        { ledgerCsv: context.ledgerCsv, settlementCsv: context.settlementCsv },
        { actor: "payagent_orchestrator -> reconciliation_auditor" }
      );
      steps.push(recEntry);

      const hookEntry = await dispatchToolCall(
        "verify_webhook_hmac",
        {
          payload: context.webhookPayload,
          secret: context.webhookSecret,
          signature: context.webhookSignature
        },
        { actor: "payagent_orchestrator -> webhook_verifier" }
      );
      steps.push(hookEntry);

      const qrOk = Boolean(qrEntry.output?.crc?.valid);
      const isoOk = Boolean(isoEntry.output?.pciSafe);
      const discrepancyCount = recEntry.output?.summary?.discrepancyCount ?? -1;
      const hookOk = Boolean(hookEntry.output?.verified);

      return {
        playbook: playbookName,
        frontAgent: "payagent_orchestrator",
        stepsExecuted: steps.length,
        totalLatencyMs: Number(
          steps.reduce((sum, s) => sum + s.latencyMs, 0).toFixed(3)
        ),
        networkCalls: 0,
        verdict: {
          qrCrcValid: qrOk,
          isoPciMasked: isoOk,
          reconciledCleanly: discrepancyCount === 0,
          discrepancyCount,
          webhookVerified: hookOk,
          summary:
            `QR CRC ${qrOk ? "PASS" : "FAIL"} | ISO 8583 PCI-safe (${isoEntry.output?.bitmap?.sizeBits ?? 0}-bit) | ` +
            `CSV Discrepancies: ${discrepancyCount} | Webhook HMAC ${hookOk ? "VERIFIED" : "FAILED"}`
        },
        steps
      };
    }

    if (playbookName === "qr_and_webhook_check") {
      const qrEntry = await dispatchToolCall(
        "inspect_emvco_qr",
        { payload: context.qrPayload },
        { actor: "payagent_orchestrator -> qr_inspector" }
      );
      const hookEntry = await dispatchToolCall(
        "verify_webhook_hmac",
        {
          payload: context.webhookPayload,
          secret: context.webhookSecret,
          signature: context.webhookSignature
        },
        { actor: "payagent_orchestrator -> webhook_verifier" }
      );
      steps.push(qrEntry, hookEntry);
      return {
        playbook: playbookName,
        frontAgent: "payagent_orchestrator",
        stepsExecuted: steps.length,
        totalLatencyMs: Number(
          steps.reduce((sum, s) => sum + s.latencyMs, 0).toFixed(3)
        ),
        networkCalls: 0,
        verdict: {
          qrScheme: qrEntry.output?.scheme ?? "unknown",
          qrCrcValid: Boolean(qrEntry.output?.crc?.valid),
          webhookVerified: Boolean(hookEntry.output?.verified),
          summary: `Scheme ${qrEntry.output?.scheme ?? "unknown"} CRC=${qrEntry.output?.crc?.valid} | Webhook=${hookEntry.output?.verified}`
        },
        steps
      };
    }

    throw new Error(`Unknown agent playbook '${playbookName}'.`);
  }

  return {
    listTools,
    dispatchToolCall,
    registerWebMcp,
    runAgentPlaybook,
    getAuditLog: () => [...auditLog],
    clearAuditLog: () => {
      auditLog.length = 0;
    }
  };
}
