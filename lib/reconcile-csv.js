/**
 * Exact BigInt Minor-Unit CSV Settlement Reconciliation Engine.
 * Zero floating-point arithmetic on money. Pure ESM + WebCrypto SHA-256 audit digest.
 */

const CURRENCY_DECIMALS = Object.freeze({
  VND: 0,
  JPY: 0,
  KRW: 0,
  IDR: 2,
  USD: 2,
  EUR: 2,
  GBP: 2,
  SGD: 2,
  THB: 2,
  BRL: 2,
  AUD: 2,
  CAD: 2,
  MYR: 2,
  PHP: 2,
  HKD: 2,
  CNY: 2,
  KWD: 3,
  BHD: 3,
  JOD: 3,
  OMR: 3,
  TND: 3
});

export function getCurrencyDecimals(currency) {
  const upper = String(currency || "USD").trim().toUpperCase();
  return Object.prototype.hasOwnProperty.call(CURRENCY_DECIMALS, upper)
    ? CURRENCY_DECIMALS[upper]
    : 2;
}

/**
 * Convert decimal string into exact BigInt minor units without floats.
 * @param {string} raw
 * @param {number} decimals
 * @returns {bigint}
 */
export function parseDecimalToMinorUnits(raw, decimals) {
  const str = String(raw ?? "").trim();
  if (!/^[+-]?\d+(\.\d+)?$/.test(str)) {
    throw new Error(`Invalid monetary amount '${str}'.`);
  }
  const negative = str.startsWith("-");
  const unsigned = str.replace(/^[+-]/, "");
  const [intPart, fracPart = ""] = unsigned.split(".");
  if (fracPart.length > decimals) {
    throw new Error(
      `Amount '${str}' has ${fracPart.length} decimal places, exceeding ${decimals} for currency.`
    );
  }
  const paddedFrac = fracPart.padEnd(decimals, "0");
  const combined = `${intPart}${paddedFrac}`.replace(/^0+(?=\d)/, "");
  const value = BigInt(combined || "0");
  return negative && value !== 0n ? -value : value;
}

/**
 * Format exact BigInt minor units back to decimal string.
 * @param {bigint} minorUnits
 * @param {number} decimals
 * @returns {string}
 */
export function formatMinorUnits(minorUnits, decimals) {
  const negative = minorUnits < 0n;
  const abs = negative ? -minorUnits : minorUnits;
  const sign = negative ? "-" : "";
  if (decimals === 0) {
    return `${sign}${abs.toString()}`;
  }
  const digits = abs.toString().padStart(decimals + 1, "0");
  const splitIdx = digits.length - decimals;
  return `${sign}${digits.slice(0, splitIdx)}.${digits.slice(splitIdx)}`;
}

/**
 * RFC 4180 CSV parser returning array of record objects keyed by lowercase headers.
 * @param {string} csvText
 */
export function parseCsv(csvText) {
  if (typeof csvText !== "string" || csvText.trim().length === 0) {
    throw new Error("CSV input must be a non-empty string.");
  }
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;
  const text = csvText.replace(/\r\n/g, "\n").replace(/\r/g, "\n");

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field.trim());
      field = "";
    } else if (ch === "\n") {
      row.push(field.trim());
      if (row.some((cell) => cell.length > 0)) {
        rows.push(row);
      }
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }
  if (inQuotes) {
    throw new Error("Unterminated quoted CSV field.");
  }
  row.push(field.trim());
  if (row.some((cell) => cell.length > 0)) {
    rows.push(row);
  }
  if (rows.length < 2) {
    throw new Error("CSV must include a header row and at least one data row.");
  }

  const headers = rows[0].map((h) => h.toLowerCase().replace(/\s+/g, "_"));
  return rows.slice(1).map((cells, idx) => {
    if (cells.length !== headers.length) {
      throw new Error(
        `CSV row ${idx + 2} has ${cells.length} columns, expected ${headers.length}.`
      );
    }
    const obj = {};
    for (let c = 0; c < headers.length; c += 1) {
      obj[headers[c]] = cells[c];
    }
    return obj;
  });
}

function normalizeRows(records, sourceName) {
  const mapped = new Map();
  const duplicates = [];

  for (let i = 0; i < records.length; i += 1) {
    const r = records[i];
    const id = r.tx_id || r.transaction_id || r.id || r.reference;
    if (!id) {
      throw new Error(`${sourceName} row ${i + 2} is missing a transaction ID column (tx_id/id/reference).`);
    }
    const currency = (r.currency || "USD").toUpperCase();
    const decimals = getCurrencyDecimals(currency);
    const minorUnits = parseDecimalToMinorUnits(r.amount, decimals);
    const status = (r.status || "settled").toLowerCase();

    const entry = {
      txId: id,
      currency,
      decimals,
      minorUnits,
      formattedAmount: formatMinorUnits(minorUnits, decimals),
      status
    };

    if (mapped.has(id)) {
      duplicates.push(entry);
    } else {
      mapped.set(id, entry);
    }
  }

  return { mapped, duplicates };
}

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Reconcile internal ledger CSV against PSP/bank settlement CSV using exact BigInt minor units.
 * @param {{ ledgerCsv: string, settlementCsv: string }} input
 */
export async function reconcileSettlementCsv(input) {
  if (!input || typeof input.ledgerCsv !== "string" || typeof input.settlementCsv !== "string") {
    throw new Error("Input must provide both 'ledgerCsv' and 'settlementCsv' strings.");
  }

  const ledgerParsed = normalizeRows(parseCsv(input.ledgerCsv), "ledgerCsv");
  const settlementParsed = normalizeRows(parseCsv(input.settlementCsv), "settlementCsv");

  const allIds = Array.from(
    new Set([...ledgerParsed.mapped.keys(), ...settlementParsed.mapped.keys()])
  ).sort();

  const matched = [];
  const discrepancies = [];
  const currencyTotals = new Map();

  function addCurrencyTotal(currency, decimals, ledgerDelta, settlementDelta) {
    const prev = currencyTotals.get(currency) ?? {
      currency,
      decimals,
      ledgerMinor: 0n,
      settlementMinor: 0n
    };
    prev.ledgerMinor += ledgerDelta;
    prev.settlementMinor += settlementDelta;
    currencyTotals.set(currency, prev);
  }

  for (const id of allIds) {
    const l = ledgerParsed.mapped.get(id);
    const s = settlementParsed.mapped.get(id);

    if (l && !s) {
      addCurrencyTotal(l.currency, l.decimals, l.minorUnits, 0n);
      discrepancies.push({
        type: "missing_in_settlement",
        txId: id,
        currency: l.currency,
        ledgerAmount: l.formattedAmount,
        settlementAmount: null
      });
      continue;
    }

    if (!l && s) {
      addCurrencyTotal(s.currency, s.decimals, 0n, s.minorUnits);
      discrepancies.push({
        type: "missing_in_ledger",
        txId: id,
        currency: s.currency,
        ledgerAmount: null,
        settlementAmount: s.formattedAmount
      });
      continue;
    }

    addCurrencyTotal(l.currency, l.decimals, l.minorUnits, 0n);
    addCurrencyTotal(s.currency, s.decimals, 0n, s.minorUnits);

    if (l.currency !== s.currency) {
      discrepancies.push({
        type: "currency_mismatch",
        txId: id,
        ledgerCurrency: l.currency,
        settlementCurrency: s.currency,
        ledgerAmount: l.formattedAmount,
        settlementAmount: s.formattedAmount
      });
      continue;
    }

    if (l.minorUnits !== s.minorUnits) {
      const delta = s.minorUnits - l.minorUnits;
      discrepancies.push({
        type: "amount_mismatch",
        txId: id,
        currency: l.currency,
        ledgerAmount: l.formattedAmount,
        settlementAmount: s.formattedAmount,
        deltaMinorUnits: delta.toString(),
        deltaFormatted: formatMinorUnits(delta, l.decimals)
      });
      continue;
    }

    if (l.status !== s.status) {
      discrepancies.push({
        type: "status_mismatch",
        txId: id,
        currency: l.currency,
        amount: l.formattedAmount,
        ledgerStatus: l.status,
        settlementStatus: s.status
      });
      continue;
    }

    matched.push({
      txId: id,
      currency: l.currency,
      amount: l.formattedAmount,
      minorUnits: l.minorUnits.toString(),
      status: l.status
    });
  }

  for (const dup of ledgerParsed.duplicates) {
    discrepancies.push({
      type: "duplicate_in_ledger",
      txId: dup.txId,
      currency: dup.currency,
      amount: dup.formattedAmount
    });
  }
  for (const dup of settlementParsed.duplicates) {
    discrepancies.push({
      type: "duplicate_in_settlement",
      txId: dup.txId,
      currency: dup.currency,
      amount: dup.formattedAmount
    });
  }

  const totalsByCurrency = Array.from(currencyTotals.values())
    .sort((a, b) => a.currency.localeCompare(b.currency))
    .map((entry) => {
      const variance = entry.settlementMinor - entry.ledgerMinor;
      return {
        currency: entry.currency,
        decimals: entry.decimals,
        ledgerTotal: formatMinorUnits(entry.ledgerMinor, entry.decimals),
        ledgerTotalMinor: entry.ledgerMinor.toString(),
        settlementTotal: formatMinorUnits(entry.settlementMinor, entry.decimals),
        settlementTotalMinor: entry.settlementMinor.toString(),
        variance: formatMinorUnits(variance, entry.decimals),
        varianceMinor: variance.toString()
      };
    });

  const canonicalReport = {
    arithmeticMode: "BigInt-minor-units",
    reconciled: discrepancies.length === 0,
    summary: {
      ledgerCount: ledgerParsed.mapped.size + ledgerParsed.duplicates.length,
      settlementCount: settlementParsed.mapped.size + settlementParsed.duplicates.length,
      matchedCount: matched.length,
      discrepancyCount: discrepancies.length
    },
    totalsByCurrency,
    discrepancies,
    matched
  };

  const auditSha256 = await sha256Hex(JSON.stringify(canonicalReport));

  return {
    ...canonicalReport,
    auditSha256
  };
}
