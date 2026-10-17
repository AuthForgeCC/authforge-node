/**
 * Generates `hwid_vectors.json` - the cross-SDK conformance vectors for HWID v2.
 *
 * Expected values come from the exported helpers in this SDK so the generator
 * cannot drift from what the client sends. Copy the output unmodified into all
 * six SDK repos in the same change.
 */
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  hwidFromMachineId,
  normalizeMachineId,
  parseIoregPlatformUuid,
  parseRegQueryMachineGuid,
} from "./authforge.mjs";

const MAC_UUID = "3F2504E0-4F89-11D3-9A0C-0305E82C3301";
const LINUX_ID = "4c4c4544003957108052b4c04f384833";
const WINDOWS_GUID = "6f2c3c4e-9a7b-4b1e-8f7e-2d3c4b5a6f70";
const LEGACY_HEX = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

const IOREG_OUTPUT = [
  "+-o J316sAP  <class IOPlatformExpertDevice, id 0x100000215, registered, matched, active, busy 0 (2104 ms), retain 39>",
  "    {",
  '      "IOPolledInterface" = "AppleARMWatchdogTimerHibernateHandler is not serializable"',
  '      "compatible" = <"J316sAP","MacBookPro18,1","AppleARM">',
  '      "IOPlatformSerialNumber" = "C02XXXXXXXXX"',
  '      "model" = <"MacBookPro18,1">',
  '      "IOPlatformUUID" = "' + MAC_UUID + '"',
  '      "manufacturer" = <"Apple Inc.">',
  "    }",
  "",
].join("\n");

const REG_OUTPUT = `\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography\r\n    MachineGuid    REG_SZ    ${WINDOWS_GUID}\r\n\r\n`;

function hwidCase(name, appId, machineId) {
  return { name, appId, machineId, hwid: hwidFromMachineId(appId, machineId) };
}

function normalizeCase(name, raw) {
  return { name, raw, expect: normalizeMachineId(raw) };
}

function ioregCase(name, output) {
  return { name, output, expect: parseIoregPlatformUuid(output) };
}

function regQueryCase(name, output) {
  return { name, output, expect: parseRegQueryMachineGuid(output) };
}

function build() {
  return {
    version: 2,
    prefix: "authforge-hwid-v2|",
    hwid: [
      hwidCase("macos_platform_uuid", "test-app", normalizeMachineId(MAC_UUID)),
      hwidCase("linux_machine_id", "test-app", LINUX_ID),
      hwidCase("windows_machine_guid", "test-app", WINDOWS_GUID),
      hwidCase("same_machine_other_app", "other-app", normalizeMachineId(MAC_UUID)),
      hwidCase("legacy_fallback", "test-app", `legacy:${LEGACY_HEX}`),
    ],
    normalize: [
      normalizeCase("uppercase_uuid", MAC_UUID),
      normalizeCase("trailing_newline", `${LINUX_ID}\n`),
      normalizeCase("crlf_and_spaces", "  ABCDEF0123456789\r\n"),
      normalizeCase("tabs", "\tabcdef0123456789\t"),
      normalizeCase("min_length", "12345678"),
      normalizeCase("max_length", "a".repeat(128)),
      normalizeCase("too_long", "a".repeat(129)),
      normalizeCase("too_short", "abc1234"),
      normalizeCase("empty", ""),
      normalizeCase("whitespace_only", "  \n"),
      normalizeCase("systemd_uninitialized", "uninitialized\n"),
      normalizeCase("all_zero_uuid", "00000000-0000-0000-0000-000000000000"),
      normalizeCase("all_zero_machine_id", "00000000000000000000000000000000\n"),
      normalizeCase("non_hex", "zzzzzzzzzzzz"),
      normalizeCase("inner_space", "abcd ef0123456789"),
    ],
    ioreg: [
      ioregCase("real_output", IOREG_OUTPUT),
      ioregCase("no_spaces", `"IOPlatformUUID"="${MAC_UUID}"`),
      ioregCase("missing", '+-o Root  <class IORegistryEntry>\n    {\n      "IOKitBuildVersion" = "Darwin"\n    }\n'),
      ioregCase("empty", ""),
    ],
    regQuery: [
      regQueryCase("real_output_crlf", REG_OUTPUT),
      regQueryCase("tabs_lf", `HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography\n\tMachineGuid\tREG_SZ\t${WINDOWS_GUID}\n`),
      regQueryCase("lowercase_name", `    machineguid    REG_SZ    ${WINDOWS_GUID}\r\n`),
      regQueryCase("wrong_type", "    MachineGuid    REG_DWORD    0x1\r\n"),
      regQueryCase("other_value", `    MachineGuidBackup    REG_SZ    ${WINDOWS_GUID}\r\n`),
      regQueryCase("error_output", "ERROR: The system was unable to find the specified registry key or value.\r\n"),
      regQueryCase("empty", ""),
    ],
  };
}

async function main() {
  const vectors = build();
  const here = path.dirname(fileURLToPath(import.meta.url));
  const outputPath = path.join(here, "hwid_vectors.json");
  await writeFile(outputPath, JSON.stringify(vectors, null, 2) + "\n", "utf8");
  console.log(outputPath);
}

main();
