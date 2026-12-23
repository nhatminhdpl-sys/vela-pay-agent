/**
 * ISO 8583:1987/1993 MTI, Bitmap (64/128-bit), and PCI-Safe Field Decoder.
 * Public open standard; zero dependencies; 100% client-side.
 */

const MTI_VERSION = Object.freeze({
  "0": "ISO 8583:1987",
  "1": "ISO 8583:1993",
  "2": "ISO 8583:2003",
  "9": "Private / National"
});

const MTI_CLASS = Object.freeze({
  "1": "Authorization",
  "2": "Financial",
  "3": "File Actions",
  "4": "Reversal / Chargeback",
  "5": "Reconciliation",
  "6": "Administrative",
  "7": "Fee Collection",
  "8": "Network Management"
});

const MTI_FUNCTION = Object.freeze({
  "0": "Request",
  "1": "Request Response",
  "2": "Advice",
  "3": "Advice Response",
  "4": "Notification",
  "5": "Notification Ack"
});

const MTI_ORIGIN = Object.freeze({
  "0": "Acquirer",
  "1": "Acquirer Repeat",
  "2": "Issuer",
  "3": "Issuer Repeat",
  "4": "Other"
});

/**
 * Standard ISO 8583 Data Elements dictionary (selected common + extended fields).
 * lengthType: "fixed" | "llvar" | "lllvar"
 */
const ISO8583_FIELDS = Object.freeze({
  1: { name: "Secondary Bitmap", format: "b64", lengthType: "fixed", length: 16 },
  2: { name: "Primary Account Number (PAN)", format: "n..19", lengthType: "llvar", pciSensitive: "pan" },
  3: { name: "Processing Code", format: "n6", lengthType: "fixed", length: 6 },
  4: { name: "Amount, Transaction", format: "n12", lengthType: "fixed", length: 12 },
  5: { name: "Amount, Settlement", format: "n12", lengthType: "fixed", length: 12 },
  6: { name: "Amount, Cardholder Billing", format: "n12", lengthType: "fixed", length: 12 },
  7: { name: "Transmission Date & Time", format: "n10", lengthType: "fixed", length: 10 },
  9: { name: "Conversion Rate, Settlement", format: "n8", lengthType: "fixed", length: 8 },
  11: { name: "System Trace Audit Number (STAN)", format: "n6", lengthType: "fixed", length: 6 },
  12: { name: "Local Transaction Time", format: "n6", lengthType: "fixed", length: 6 },
  13: { name: "Local Transaction Date", format: "n4", lengthType: "fixed", length: 4 },
  14: { name: "Date, Expiration", format: "n4", lengthType: "fixed", length: 4, pciSensitive: "expiry" },
  15: { name: "Date, Settlement", format: "n4", lengthType: "fixed", length: 4 },
  18: { name: "Merchant Type (MCC)", format: "n4", lengthType: "fixed", length: 4 },
  22: { name: "Point of Service Entry Mode", format: "n3", lengthType: "fixed", length: 3 },
  23: { name: "Application PAN Sequence Number", format: "n3", lengthType: "fixed", length: 3 },
  25: { name: "Point of Service Condition Code", format: "n2", lengthType: "fixed", length: 2 },
  26: { name: "Point of Service Capture Code", format: "n2", lengthType: "fixed", length: 2 },
  32: { name: "Acquiring Institution ID Code", format: "n..11", lengthType: "llvar" },
  33: { name: "Forwarding Institution ID Code", format: "n..11", lengthType: "llvar" },
  35: { name: "Track 2 Data", format: "z..37", lengthType: "llvar", pciSensitive: "track" },
  36: { name: "Track 3 Data", format: "z..104", lengthType: "lllvar", pciSensitive: "track" },
  37: { name: "Retrieval Reference Number (RRN)", format: "an12", lengthType: "fixed", length: 12 },
  38: { name: "Authorization ID Response", format: "an6", lengthType: "fixed", length: 6 },
  39: { name: "Response Code", format: "an2", lengthType: "fixed", length: 2 },
  41: { name: "Card Acceptor Terminal ID", format: "ans8", lengthType: "fixed", length: 8 },
  42: { name: "Card Acceptor ID Code", format: "ans15", lengthType: "fixed", length: 15 },
  43: { name: "Card Acceptor Name/Location", format: "ans40", lengthType: "fixed", length: 40 },
  45: { name: "Track 1 Data", format: "ans..76", lengthType: "llvar", pciSensitive: "track" },
  48: { name: "Additional Data - Private", format: "ans..999", lengthType: "lllvar" },
  49: { name: "Currency Code, Transaction", format: "a3", lengthType: "fixed", length: 3 },
  50: { name: "Currency Code, Settlement", format: "a3", lengthType: "fixed", length: 3 },
  52: { name: "Personal Identification Number (PIN) Data", format: "b64", lengthType: "fixed", length: 16, pciSensitive: "pin" },
  53: { name: "Security Related Control Info", format: "n16", lengthType: "fixed", length: 16 },
  54: { name: "Additional Amounts", format: "an..120", lengthType: "lllvar" },
  55: { name: "ICC / EMV System Related Data", format: "ans..999", lengthType: "lllvar", pciSensitive: "emv" },
  60: { name: "Advice/Reason Code (Private)", format: "ans..999", lengthType: "lllvar" },
  62: { name: "Private Field 62", format: "ans..999", lengthType: "lllvar" },
  63: { name: "Private Field 63", format: "ans..999", lengthType: "lllvar" },
  64: { name: "Message Authentication Code (MAC)", format: "b64", lengthType: "fixed", length: 16 },
  70: { name: "Network Management Information Code", format: "n3", lengthType: "fixed", length: 3 },
  90: { name: "Original Data Elements", format: "n42", lengthType: "fixed", length: 42 },
  95: { name: "Replacement Amounts", format: "an42", lengthType: "fixed", length: 42 },
  100: { name: "Receiving Institution ID Code", format: "n..11", lengthType: "llvar" },
  102: { name: "Account Identification 1", format: "ans..28", lengthType: "llvar" },
  103: { name: "Account Identification 2", format: "ans..28", lengthType: "llvar" },
  128: { name: "Message Authentication Code (MAC 2)", format: "b64", lengthType: "fixed", length: 16 }
});

function maskPciValue(fieldId, rawValue, pciType) {
  if (pciType === "pan") {
    const clean = rawValue.replace(/\s+/g, "");
    if (clean.length <= 10) return "*".repeat(clean.length);
    return `${clean.slice(0, 6)}${"*".repeat(clean.length - 10)}${clean.slice(-4)}`;
  }
  if (pciType === "expiry") {
    return "**/**";
  }
  if (pciType === "track") {
    return `[REDACTED_TRACK_DE${fieldId} len=${rawValue.length}]`;
  }
  if (pciType === "pin") {
    return "[REDACTED_PIN_BLOCK]";
  }
  if (pciType === "emv") {
    return `[MASKED_ICC_EMV len=${rawValue.length}]`;
  }
  return rawValue;
}

function decodeMti(mti) {
  if (!/^\d{4}$/.test(mti)) {
    throw new Error(`Invalid MTI '${mti}': expected 4 numeric digits.`);
  }
  return {
    code: mti,
    version: MTI_VERSION[mti[0]] ?? "Unknown",
    messageClass: MTI_CLASS[mti[1]] ?? "Reserved",
    function: MTI_FUNCTION[mti[2]] ?? "Reserved",
    origin: MTI_ORIGIN[mti[3]] ?? "Reserved"
  };
}

function hexBitmapToActiveBits(hexBitmap, bitOffset) {
  if (!/^[0-9A-Fa-f]{16}$/.test(hexBitmap)) {
    throw new Error(`Invalid 64-bit hex bitmap segment '${hexBitmap}'.`);
  }
  const bits = [];
  for (let i = 0; i < 16; i += 1) {
    const nibble = Number.parseInt(hexBitmap[i], 16);
    for (let b = 3; b >= 0; b -= 1) {
      const bitIndex = bitOffset + i * 4 + (4 - b);
      if ((nibble & (1 << b)) !== 0) {
        bits.push(bitIndex);
      }
    }
  }
  return bits;
}

/**
 * Decode an ISO 8583 ASCII/hex payload starting with MTI (e.g. "0200F220..."),
 * or decode a standalone MTI + bitmap when payload stops after bitmap.
 * @param {{ message: string }} input
 */
export function decodeIso8583Bitmap(input) {
  if (!input || typeof input.message !== "string") {
    throw new Error("Input must provide a 'message' string.");
  }
  const compact = input.message.trim().replace(/\s+/g, "");
  if (compact.length < 20) {
    throw new Error("ISO 8583 message too short (minimum 4-char MTI + 16-hex-char primary bitmap).");
  }

  const mtiStr = compact.slice(0, 4);
  const mti = decodeMti(mtiStr);

  const primaryBitmapHex = compact.slice(4, 20).toUpperCase();
  const primaryBits = hexBitmapToActiveBits(primaryBitmapHex, 0);
  const hasSecondaryBitmap = primaryBits.includes(1);

  let secondaryBitmapHex = null;
  let dataStart = 20;
  let activeFields = [...primaryBits];

  if (hasSecondaryBitmap) {
    if (compact.length < 36) {
      throw new Error("Bit 1 is set (Secondary Bitmap present), but message has fewer than 36 chars.");
    }
    secondaryBitmapHex = compact.slice(20, 36).toUpperCase();
    const secondaryBits = hexBitmapToActiveBits(secondaryBitmapHex, 64);
    activeFields = [...primaryBits, ...secondaryBits];
    dataStart = 36;
  }

  const body = compact.slice(dataStart);
  let cursor = 0;
  let parseStoppedReason = null;
  const decodedFields = [];

  for (const fieldId of activeFields) {
    if (fieldId === 1) {
      decodedFields.push({
        field: 1,
        name: ISO8583_FIELDS[1].name,
        format: ISO8583_FIELDS[1].format,
        present: true,
        value: secondaryBitmapHex,
        masked: false
      });
      continue;
    }

    const spec = ISO8583_FIELDS[fieldId] ?? {
      name: `Data Element ${fieldId}`,
      format: "unknown",
      lengthType: "unknown"
    };

    if (body.length === 0) {
      decodedFields.push({
        field: fieldId,
        name: spec.name,
        format: spec.format,
        present: true,
        value: null,
        masked: false
      });
      continue;
    }

    if (parseStoppedReason || spec.lengthType === "unknown") {
      if (!parseStoppedReason && spec.lengthType === "unknown") {
        parseStoppedReason = `Unknown field length definition at DE ${fieldId}; remaining payload unparsed.`;
      }
      decodedFields.push({
        field: fieldId,
        name: spec.name,
        format: spec.format,
        present: true,
        value: null,
        masked: false
      });
      continue;
    }

    let rawVal = null;
    if (spec.lengthType === "fixed") {
      if (cursor + spec.length > body.length) {
        parseStoppedReason = `Truncated fixed field DE ${fieldId} at body offset ${cursor}.`;
      } else {
        rawVal = body.slice(cursor, cursor + spec.length);
        cursor += spec.length;
      }
    } else if (spec.lengthType === "llvar" || spec.lengthType === "lllvar") {
      const prefixLen = spec.lengthType === "llvar" ? 2 : 3;
      if (cursor + prefixLen > body.length) {
        parseStoppedReason = `Truncated length prefix for DE ${fieldId} at body offset ${cursor}.`;
      } else {
        const lenStr = body.slice(cursor, cursor + prefixLen);
        if (!/^\d+$/.test(lenStr)) {
          parseStoppedReason = `Non-numeric length prefix '${lenStr}' for DE ${fieldId}.`;
        } else {
          const valLen = Number.parseInt(lenStr, 10);
          const valStart = cursor + prefixLen;
          if (valStart + valLen > body.length) {
            parseStoppedReason = `Truncated variable field DE ${fieldId} (declared ${valLen} chars).`;
          } else {
            rawVal = body.slice(valStart, valStart + valLen);
            cursor = valStart + valLen;
          }
        }
      }
    }

    if (rawVal === null) {
      decodedFields.push({
        field: fieldId,
        name: spec.name,
        format: spec.format,
        present: true,
        value: null,
        masked: false
      });
    } else {
      const masked = Boolean(spec.pciSensitive);
      decodedFields.push({
        field: fieldId,
        name: spec.name,
        format: spec.format,
        present: true,
        value: masked ? maskPciValue(fieldId, rawVal, spec.pciSensitive) : rawVal,
        masked
      });
    }
  }

  return {
    standard: "ISO 8583 Financial Transaction Card Originated Messages",
    pciSafe: true,
    mti,
    bitmap: {
      sizeBits: hasSecondaryBitmap ? 128 : 64,
      primaryHex: primaryBitmapHex,
      secondaryHex: secondaryBitmapHex,
      activeFieldNumbers: activeFields
    },
    fields: decodedFields,
    payloadConsumedChars: body.length > 0 ? cursor : 0,
    payloadTotalChars: body.length,
    parseWarnings: parseStoppedReason ? [parseStoppedReason] : []
  };
}
