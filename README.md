# Vela PayAgent

**Offline-First Agentic Payment Diagnostics & BigInt Settlement Reconciliation Web App**
Built by **Vela Micro-Studio** for the **Open Agentic Web Challenge** (Cognizant AI Lab, MIT Media Lab NANDA, Mozilla Otari, AWS).

## Why Vela PayAgent?

Finance teams, payment engineers, and merchant ops routinely inspect sensitive payloads—EMVCo QR codes (VietQR, PromptPay, Pix, PayNow), ISO 8583 authorization frames, multi-currency settlement CSVs, and webhook HMAC secrets—by pasting them into random online tools or shipping them to hosted LLM backends.

**Vela PayAgent** solves this with a zero-dependency, 100% client-side ESM web app that conforms to both:
- **Worldwide Agentic Web (WWAW) MVP 0.3**: publishes `./agent-manifest.json`, `./.well-known/agent-manifest.json`, and `./networks/vela_payagent.network.json` (`front_man`: `payagent_orchestrator`).
- **WebMCP**: auto-registers all 4 deterministic tools via `document.modelContext` (with `navigator.modelContext` fallback) so browser agents and extensions can invoke structured JSON-Schema tools without DOM scraping.

## Exposed Deterministic Tools

1. **`inspect_emvco_qr`** ([lib/emvco-qr.js](./lib/emvco-qr.js))
   - Recursive TLV parser for EMVCo Merchant-Presented QR payloads (VietQR/NAPAS 247, PromptPay, Pix, PayNow, QRIS, DuitNow).
   - Verifies tag `63` checksum using `CRC-16/CCITT-FALSE` (`0x1021`, init `0xFFFF`).
2. **`decode_iso8583_bitmap`** ([lib/iso8583.js](./lib/iso8583.js))
   - Decodes MTI + Primary/Secondary 64/128-bit bitmaps and parses standard Data Elements.
   - Enforces PCI-safe masking on PAN (DE 2), Expiry (DE 14), Track data (DE 35/36/45), PIN blocks (DE 52), and ICC EMV (DE 55).
3. **`reconcile_settlement_csv`** ([lib/reconcile-csv.js](./lib/reconcile-csv.js))
   - RFC 4180 CSV parser + exact `BigInt` minor-unit arithmetic (zero IEEE-754 floats) across 0-decimal (`VND`, `JPY`), 2-decimal (`USD`, `THB`, `SGD`, `BRL`), and 3-decimal (`KWD`, `BHD`) currencies.
   - Detects `amount_mismatch`, `missing_in_settlement`, `missing_in_ledger`, `status_mismatch`, `currency_mismatch`, and duplicates, plus outputs a canonical WebCrypto SHA-256 `auditSha256` digest.
4. **`verify_webhook_hmac`** ([lib/webhook-hmac.js](./lib/webhook-hmac.js))
   - Uses WebCrypto `crypto.subtle` HMAC-SHA256 with constant-time comparison across raw hex, `sha256=<hex>`, base64, and timestamped `t=<epoch>,v1=<hex>` signatures + replay window checks.

## Security & Privacy Guarantees

- **Strict CSP**: `default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'`
- **Zero `innerHTML`**: All DOM updates use `textContent` and `createElement`.
- **Zero External Network Calls**: All inspection, cryptography, and reconciliation run strictly in-browser (`networkCalls: 0` logged on every agent action).

## Run Locally & Test

```bash
# Serve locally (any static HTTP server)
python3 -m http.server 8080

# Syntax check & unit tests (Node 22+, zero npm dependencies)
node --check app.js
node --test tests/*.test.mjs
```

## License

MIT — see [LICENSE](./LICENSE).
