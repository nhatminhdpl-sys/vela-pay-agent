/**
 * EMVCo Merchant-Presented QR Code Parser & CRC-16/CCITT-FALSE Verifier.
 * Public open standard (EMVCo QR Code Specification for Payment Systems).
 * Zero external dependencies; 100% client-side.
 */

const ISO_4217_NUMERIC = Object.freeze({
  "036": { code: "AUD", name: "Australian Dollar", decimals: 2 },
  "124": { code: "CAD", name: "Canadian Dollar", decimals: 2 },
  "156": { code: "CNY", name: "Chinese Yuan", decimals: 2 },
  "344": { code: "HKD", name: "Hong Kong Dollar", decimals: 2 },
  "360": { code: "IDR", name: "Indonesian Rupiah", decimals: 2 },
  "392": { code: "JPY", name: "Japanese Yen", decimals: 0 },
  "410": { code: "KRW", name: "South Korean Won", decimals: 0 },
  "458": { code: "MYR", name: "Malaysian Ringgit", decimals: 2 },
  "608": { code: "PHP", name: "Philippine Peso", decimals: 2 },
  "702": { code: "SGD", name: "Singapore Dollar", decimals: 2 },
  "704": { code: "VND", name: "Vietnamese Dong", decimals: 0 },
  "764": { code: "THB", name: "Thai Baht", decimals: 2 },
  "826": { code: "GBP", name: "British Pound", decimals: 2 },
  "840": { code: "USD", name: "US Dollar", decimals: 2 },
  "978": { code: "EUR", name: "Euro", decimals: 2 },
  "986": { code: "BRL", name: "Brazilian Real", decimals: 2 }
});

const ROOT_TAG_LABELS = Object.freeze({
  "00": "Payload Format Indicator",
  "01": "Point of Initiation Method",
  "52": "Merchant Category Code",
  "53": "Transaction Currency",
  "54": "Transaction Amount",
  "55": "Tip or Convenience Indicator",
  "56": "Value of Convenience Fee Fixed",
  "57": "Value of Convenience Fee Percentage",
  "58": "Country Code",
  "59": "Merchant Name",
  "60": "Merchant City",
  "61": "Postal Code",
  "62": "Additional Data Field Template",
  "63": "CRC",
  "64": "Merchant Information - Language Template"
});

const ADDITIONAL_DATA_LABELS = Object.freeze({
  "01": "Bill Number",
  "02": "Mobile Number",
  "03": "Store Label",
  "04": "Loyalty Number",
  "05": "Reference Label",
  "06": "Customer Label",
  "07": "Terminal Label",
  "08": "Purpose of Transaction",
  "09": "Additional Consumer Data Request"
});

const SCHEME_BY_AID = Object.freeze({
  A000000727: "VietQR / NAPAS 247",
  A000000677010111: "Thai PromptPay (Merchant-Presented)",
  A000000677010112: "Thai PromptPay (Bill Payment)",
  A000000677010113: "Thai PromptPay (Cross-Border)",
  "BR.GOV.BCB.PIX": "Brazil Pix",
  "SG.PAYNOW": "Singapore PayNow",
  "COM.PP.QRIS": "Indonesia QRIS",
  "MY.DQR": "Malaysia DuitNow QR"
});

/**
 * Compute CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, no reflect, xorOut 0x0000).
 * @param {string} input
 * @returns {string} 4-character uppercase hex string
 */
export function computeCrc16CcittFalse(input) {
  const bytes = new TextEncoder().encode(input);
  let crc = 0xffff;
  for (let i = 0; i < bytes.length; i += 1) {
    crc ^= bytes[i] << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc.toString(16).toUpperCase().padStart(4, "0");
}

/**
 * Parse a flat TLV string into tag-length-value objects.
 * @param {string} raw
 * @returns {Array<{ tag: string, length: number, value: string, start: number, end: number }>}
 */
export function parseTlvSequence(raw) {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new Error("TLV payload must be a non-empty string.");
  }
  const items = [];
  let cursor = 0;
  while (cursor < raw.length) {
    if (cursor + 4 > raw.length) {
      throw new Error(`Truncated TLV header at offset ${cursor}.`);
    }
    const tag = raw.slice(cursor, cursor + 2);
    const lenStr = raw.slice(cursor + 2, cursor + 4);
    if (!/^\d{2}$/.test(tag) || !/^\d{2}$/.test(lenStr)) {
      throw new Error(`Invalid TLV tag/length '${raw.slice(cursor, cursor + 4)}' at offset ${cursor}.`);
    }
    const length = Number.parseInt(lenStr, 10);
    const valueStart = cursor + 4;
    const valueEnd = valueStart + length;
    if (valueEnd > raw.length) {
      throw new Error(
        `TLV tag ${tag} declares length ${length} at offset ${cursor}, exceeding payload bounds.`
      );
    }
    const value = raw.slice(valueStart, valueEnd);
    items.push({ tag, length, value, start: cursor, end: valueEnd });
    cursor = valueEnd;
  }
  return items;
}

function getRootTagLabel(tag) {
  if (ROOT_TAG_LABELS[tag]) return ROOT_TAG_LABELS[tag];
  const n = Number.parseInt(tag, 10);
  if (n >= 2 && n <= 25) return `Primitive Payment Network (${tag})`;
  if (n >= 26 && n <= 51) return `Merchant Account Information (${tag})`;
  if (n >= 65 && n <= 79) return `EMVCo RFU Template (${tag})`;
  if (n >= 80 && n <= 99) return `Unreserved Template (${tag})`;
  return `Tag ${tag}`;
}

function isNestedTemplateTag(tag) {
  const n = Number.parseInt(tag, 10);
  return (n >= 26 && n <= 51) || n === 62 || n === 64 || (n >= 80 && n <= 99);
}

function detectScheme(merchantAccounts) {
  for (const acct of merchantAccounts) {
    const aidEntry = acct.subTags.find((sub) => sub.tag === "00");
    if (!aidEntry) continue;
    const normalizedAid = aidEntry.value.trim().toUpperCase();
    for (const [prefix, label] of Object.entries(SCHEME_BY_AID)) {
      if (normalizedAid === prefix || normalizedAid.startsWith(prefix)) {
        return { scheme: label, aid: aidEntry.value, rootTag: acct.tag };
      }
    }
    return { scheme: `Custom / AID ${aidEntry.value}`, aid: aidEntry.value, rootTag: acct.tag };
  }
  return { scheme: "Generic EMVCo QR", aid: null, rootTag: null };
}

/**
 * Inspect an EMVCo QR payload string.
 * @param {{ payload: string }} input
 */
export function inspectEmvcoQr(input) {
  if (!input || typeof input.payload !== "string") {
    throw new Error("Input must provide a 'payload' string.");
  }
  const payload = input.payload.trim();
  if (payload.length < 12) {
    throw new Error("EMVCo QR payload is too short.");
  }

  const rootItems = parseTlvSequence(payload);
  const warnings = [];
  const tags = [];
  const merchantAccounts = [];
  let additionalData = null;

  for (const item of rootItems) {
    const label = getRootTagLabel(item.tag);
    let subTags = null;

    if (isNestedTemplateTag(item.tag)) {
      try {
        const parsedSubs = parseTlvSequence(item.value);
        subTags = parsedSubs.map((sub) => ({
          tag: sub.tag,
          length: sub.length,
          value: sub.value,
          label:
            item.tag === "62"
              ? ADDITIONAL_DATA_LABELS[sub.tag] ?? `Additional Data (${sub.tag})`
              : sub.tag === "00"
                ? "Globally Unique Identifier (AID)"
                : `Sub-tag ${sub.tag}`
        }));
      } catch (err) {
        warnings.push(`Tag ${item.tag} nested TLV parse warning: ${err.message}`);
      }
    }

    const entry = {
      tag: item.tag,
      label,
      length: item.length,
      value: item.value,
      ...(subTags ? { subTags } : {})
    };
    tags.push(entry);

    const tagNum = Number.parseInt(item.tag, 10);
    if (tagNum >= 26 && tagNum <= 51 && subTags) {
      merchantAccounts.push({ tag: item.tag, subTags });
    }
    if (item.tag === "62" && subTags) {
      additionalData = Object.fromEntries(
        subTags.map((s) => [s.label, s.value])
      );
    }
  }

  const byTag = Object.fromEntries(tags.map((t) => [t.tag, t]));
  const crcItem = rootItems.find((t) => t.tag === "63");
  const lastItem = rootItems[rootItems.length - 1];

  let crcValid = false;
  let actualCrc = null;
  let expectedCrc = null;

  if (!crcItem) {
    warnings.push("Missing mandatory CRC tag 63.");
  } else {
    actualCrc = crcItem.value.toUpperCase();
    if (lastItem?.tag !== "63") {
      warnings.push("CRC tag 63 should be the final TLV element in the payload.");
    }
    if (crcItem.length !== 4 || !/^[0-9A-Fa-f]{4}$/.test(crcItem.value)) {
      warnings.push("CRC tag 63 value must be 4 hexadecimal characters.");
    } else {
      const signedPrefix = payload.slice(0, crcItem.start + 4);
      expectedCrc = computeCrc16CcittFalse(signedPrefix);
      crcValid = actualCrc === expectedCrc;
      if (!crcValid) {
        warnings.push(`CRC mismatch: payload has ${actualCrc}, computed ${expectedCrc}.`);
      }
    }
  }

  if (byTag["00"]?.value !== "01") {
    warnings.push("Tag 00 (Payload Format Indicator) is missing or not '01'.");
  }

  const poi = byTag["01"]?.value ?? null;
  const initiationMethod =
    poi === "11" ? "static" : poi === "12" ? "dynamic" : poi ? `unknown (${poi})` : null;

  const currencyCode = byTag["53"]?.value ?? null;
  const currencyInfo = currencyCode ? ISO_4217_NUMERIC[currencyCode] ?? null : null;
  const schemeInfo = detectScheme(merchantAccounts);

  return {
    standard: "EMVCo Merchant-Presented QR v1.0",
    valid: crcValid && warnings.length === 0,
    crc: {
      valid: crcValid,
      algorithm: "CRC-16/CCITT-FALSE",
      actual: actualCrc,
      expected: expectedCrc
    },
    scheme: schemeInfo.scheme,
    aid: schemeInfo.aid,
    initiationMethod,
    merchant: {
      name: byTag["59"]?.value ?? null,
      city: byTag["60"]?.value ?? null,
      countryCode: byTag["58"]?.value ?? null,
      categoryCode: byTag["52"]?.value ?? null,
      postalCode: byTag["61"]?.value ?? null
    },
    transaction: {
      currencyNumeric: currencyCode,
      currencyAlpha: currencyInfo?.code ?? null,
      currencyName: currencyInfo?.name ?? null,
      amount: byTag["54"]?.value ?? null
    },
    additionalData,
    merchantAccounts: merchantAccounts.map((acct) => ({
      tag: acct.tag,
      fields: Object.fromEntries(acct.subTags.map((s) => [s.tag, s.value]))
    })),
    tags,
    warnings
  };
}
