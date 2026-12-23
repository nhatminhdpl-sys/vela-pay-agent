import { computeCrc16CcittFalse } from "./emvco-qr.js";
import { computeHmacSha256 } from "./webhook-hmac.js";

export function tlv(tag, value) {
  return `${tag}${String(value.length).padStart(2, "0")}${value}`;
}

function buildEmvcoPayload(bodyWithoutCrc) {
  const prefix = `${bodyWithoutCrc}6304`;
  return `${prefix}${computeCrc16CcittFalse(prefix)}`;
}

function buildBitmapHex(bits, sizeBits = 64) {
  const totalNibbles = sizeBits / 4;
  const active = new Set(bits);
  if (sizeBits === 128) active.add(1);
  let hex = "";
  for (let n = 0; n < totalNibbles; n += 1) {
    let nibble = 0;
    for (let b = 0; b < 4; b += 1) {
      const bitIndex = n * 4 + b + 1;
      if (active.has(bitIndex)) {
        nibble |= 1 << (3 - b);
      }
    }
    hex += nibble.toString(16).toUpperCase();
  }
  return hex;
}

export const SAMPLE_VIETQR = buildEmvcoPayload(
  [
    tlv("00", "01"),
    tlv("01", "12"),
    tlv(
      "38",
      [
        tlv("00", "A000000727"),
        tlv("01", [tlv("00", "970436"), tlv("01", "1012345678901")].join("")),
        tlv("02", "QRIBFTTA")
      ].join("")
    ),
    tlv("53", "704"),
    tlv("54", "250000"),
    tlv("58", "VN"),
    tlv("59", "VELA MICRO CAFE"),
    tlv("60", "HO CHI MINH"),
    tlv("62", [tlv("01", "INV0421"), tlv("08", "COFFEE")].join(""))
  ].join("")
);

export const SAMPLE_PROMPTPAY = buildEmvcoPayload(
  [
    tlv("00", "01"),
    tlv("01", "11"),
    tlv("29", [tlv("00", "A000000677010111"), tlv("01", "0066812345678")].join("")),
    tlv("53", "764"),
    tlv("54", "99.50"),
    tlv("58", "TH"),
    tlv("60", "BANGKOK"),
    tlv("62", tlv("05", "ORDER-8841"))
  ].join("")
);

export const SAMPLE_PIX = buildEmvcoPayload(
  [
    tlv("00", "01"),
    tlv("26", [tlv("00", "BR.GOV.BCB.PIX"), tlv("01", "+5511999998888")].join("")),
    tlv("52", "0000"),
    tlv("53", "986"),
    tlv("54", "42.00"),
    tlv("58", "BR"),
    tlv("59", "VELA STUDIO"),
    tlv("60", "SAO PAULO"),
    tlv("62", tlv("05", "***"))
  ].join("")
);

/**
 * ISO 8583:1987 0200 Financial Request (64-bit primary bitmap)
 * Bits: 2, 3, 4, 7, 11, 12, 13, 14, 32, 37, 39, 41, 49
 */
export const SAMPLE_ISO_0200 = [
  "0200",
  buildBitmapHex([2, 3, 4, 7, 11, 12, 13, 14, 32, 37, 39, 41, 49], 64),
  "164111111111111111",
  "000000",
  "000000250000",
  "1223014500",
  "123456",
  "014500",
  "1223",
  "2712",
  "06970436",
  "122300000001",
  "00",
  "TERM0001",
  "704"
].join("");

/**
 * ISO 8583:1987 0210 Financial Response (128-bit secondary bitmap)
 * Bits: 1, 2, 3, 4, 7, 11, 32, 37, 39, 41, 128
 */
export const SAMPLE_ISO_0210 = [
  "0210",
  buildBitmapHex([1, 2, 3, 4, 7, 11, 32, 37, 39, 41, 128], 128),
  "164111111111111111",
  "000000",
  "000000250000",
  "1223014501",
  "123456",
  "06970436",
  "122300000001",
  "00",
  "TERM0001",
  "ABCDEF1234567890"
].join("");

export const SAMPLE_LEDGER_CSV = [
  "tx_id,amount,currency,status",
  "TX-1001,250000,VND,settled",
  "TX-1002,19.99,USD,settled",
  "TX-1003,0.30,USD,settled",
  "TX-1004,150000,VND,settled",
  "TX-1005,42.50,SGD,settled"
].join("\n");

export const SAMPLE_SETTLEMENT_CSV = [
  "tx_id,amount,currency,status",
  "TX-1001,250000,VND,settled",
  "TX-1002,19.95,USD,settled",
  "TX-1003,0.30,USD,settled",
  "TX-1005,42.50,SGD,settled",
  "TX-1006,12.00,USD,settled"
].join("\n");

export const SAMPLE_WEBHOOK_PAYLOAD =
  '{"event":"payment.settled","tx_id":"TX-1001","amount":"250000","currency":"VND"}';

export const SAMPLE_WEBHOOK_SECRET = "whsec_vela_demo_local_key_2027";

export async function buildSampleWebhookVector() {
  const ts = 1766454486;
  const sig = await computeHmacSha256(
    SAMPLE_WEBHOOK_SECRET,
    `${ts}.${SAMPLE_WEBHOOK_PAYLOAD}`
  );
  return {
    payload: SAMPLE_WEBHOOK_PAYLOAD,
    secret: SAMPLE_WEBHOOK_SECRET,
    signature: `t=${ts},v1=${sig.hex}`,
    timestamp: ts
  };
}
