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
  hwidReportFields,
  hwidReportWords,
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

/**
 * One client, from construction to the first use of its HWID. `construction`
 * and `late` are what the read of the machine id gave: `{ result: "id",
 * attempt }` or `{ result: <a fallbackReasons word> }`; `null` means that
 * read must not happen. `address` says whether the legacy fingerprint has a
 * network address. `expect` is the settled state, with how many fallback
 * warnings were written, and `fields` what a validation, a renewal and an
 * offline activation add to their request body.
 */
function reportCase(name, { override = false, construction = null, late = null, address = null }, expect) {
  const state = { source: expect.source, read: expect.read, reason: expect.reason, address: expect.address };
  return { name, override, construction, late, address, expect, fields: hwidReportFields(state) };
}

const readOk = (attempt = 1) => ({ result: "id", attempt });
const readFailed = (reason) => ({ result: reason });

function buildReport() {
  const cases = [
    reportCase("override_reads_nothing", { override: true }, { source: "override", warnings: 0 }),
    reportCase("first_read", { construction: readOk(1) }, { source: "machine-id", read: "first", warnings: 0 }),
    reportCase("retry_at_construction", { construction: readOk(2) }, { source: "machine-id", read: "retry", warnings: 0 }),
    reportCase("late_read_after_timeout", { construction: readFailed("timeout"), late: readOk(1) }, { source: "machine-id", read: "late", warnings: 0 }),
    reportCase("late_read_after_missing_file", { construction: readFailed("no-file"), late: readOk(1) }, { source: "machine-id", read: "late", warnings: 0 }),
    reportCase(
      "fallback_reports_the_late_reason",
      { construction: readFailed("timeout"), late: readFailed("failed"), address: "found" },
      { source: "legacy", reason: "failed", address: "found", warnings: 1 },
    ),
    reportCase(
      "fallback_without_a_network_address",
      { construction: readFailed("no-file"), late: readFailed("no-file"), address: "none" },
      { source: "legacy", reason: "no-file", address: "none", warnings: 1 },
    ),
  ];
  for (const reason of hwidReportWords.fallbackReasons) {
    cases.push(
      reportCase(
        `fallback_${reason.replaceAll("-", "_")}`,
        { construction: readFailed(reason), late: readFailed(reason), address: "found" },
        { source: "legacy", reason, address: "found", warnings: 1 },
      ),
    );
  }
  return {
    fields: ["hwidSource", "hwidRead", "hwidFallbackReason", "hwidFallbackAddress"],
    paths: ["/auth/validate", "/auth/renew", "/auth/offline/activate"],
    sources: [...hwidReportWords.sources],
    reads: [...hwidReportWords.reads],
    fallbackReasons: [...hwidReportWords.fallbackReasons],
    fallbackAddresses: [...hwidReportWords.fallbackAddresses],
    cases,
  };
}

function build() {
  return {
    version: 3,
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
    report: buildReport(),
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
