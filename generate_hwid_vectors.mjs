/**
 * Generates `hwid_vectors.json` - the cross-SDK conformance vectors for HWID v2.
 *
 * Expected values come from the exported helpers in this SDK so the generator
 * cannot drift from what the client sends. Copy the output unmodified into all
 * six SDK repos in the same change.
 */
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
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

// ---------------------------------------------------------------------------
// The legacy fingerprint of the Python, C# and C++ SDKs. The Node SDK has no
// disk input and none of the two rules below; the reference functions live
// here so that the three SDKs are held to one answer.
// ---------------------------------------------------------------------------

const UUID_TOKEN = /[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}/;
const ASCII_SPACE = /^[ \t\r\n\v\f]+|[ \t\r\n\v\f]+$/g;

/**
 * The disk input of the legacy fingerprint on macOS, from the text that
 * `/usr/sbin/system_profiler SPStorageDataType` prints: the volume UUID of
 * the data volume, or of the root volume where there is no data volume, in
 * lower case; `empty` when the report names neither.
 *
 * Until 3.2.0 the input was the first 256 characters of the report, which
 * hold the free space of the first volume in bytes, so the fingerprint was
 * new on nearly every start. Which volume comes first also depends on what
 * is mounted. The data volume's UUID stays until the volume is erased.
 */
export function macosDiskInput(report) {
  const lines = String(report).split("\n").map((line) => line.replace(ASCII_SPACE, ""));
  const volumeUuid = (mountPoint) => {
    const at = lines.findIndex((line) => line.endsWith(`: ${mountPoint}`));
    if (at < 0) {
      return null;
    }
    // The lines of one volume, up to the blank line that ends them.
    for (let i = at + 1; i < lines.length && lines[i] !== ""; i += 1) {
      const token = UUID_TOKEN.exec(lines[i]);
      if (token) {
        return token[0].toLowerCase();
      }
    }
    return null;
  };
  return volumeUuid("/System/Volumes/Data") ?? volumeUuid("/") ?? "empty";
}

const VOLUME = (name, fields) => [`    ${name}:`, "", ...fields.map((field) => `      ${field}`), ""];
const DRIVE = [
  "Physical Drive:",
  "    Device Name: APPLE SSD AP0256Z",
  "    Media Name: AppleAPFSMedia",
  "    Medium Type: SSD",
  "    Protocol: Apple Fabric",
  "    Internal: Yes",
  "    Partition Map Type: Unknown",
  "    S.M.A.R.T. Status: Verified",
];
const UPDATE_UUID = "0C5E0F0A-6A1B-4D3C-9E2F-1A2B3C4D5E6F";
const DATA_UUID = "7B1D9C2E-3F4A-4B5C-8D6E-9F0A1B2C3D4E";
const ROOT_UUID = "A1B2C3D4-E5F6-4789-8ABC-DEF012345678";
const IMAGE_UUID = "D4C3B2A1-0F9E-4D8C-B7A6-5E4F3D2C1B0A";
const volumeFields = (free, mountPoint, bsdName, uuid, labels = {}) => [
  `${labels.free ?? "Free:"} ${free}`,
  `${labels.capacity ?? "Capacity:"} 245.11 GB (245,107,195,904 bytes)`,
  `${labels.mountPoint ?? "Mount Point:"} ${mountPoint}`,
  "File System: APFS",
  "Writable: Yes",
  "Ignore Ownership: No",
  `BSD Name: ${bsdName}`,
  ...(uuid === null ? [] : [`${labels.uuid ?? "Volume UUID:"} ${uuid}`]),
  ...DRIVE,
];
/** A report as macOS 26 prints it: the update mount first, then the data volume, then the root snapshot. */
function storageReport({ free = "113.12 GB (113,124,442,112 bytes)", updateMount = true, dataUuid = DATA_UUID, rootUuid = ROOT_UUID, extra = [], eol = "\n" } = {}) {
  return [
    "Storage:",
    "",
    ...(updateMount ? VOLUME("Macintosh HD", volumeFields(free, "/System/Volumes/Update/mnt1", "disk3s1", UPDATE_UUID)) : []),
    ...(dataUuid === false ? [] : VOLUME("Data", volumeFields(free, "/System/Volumes/Data", "disk3s5", dataUuid))),
    ...VOLUME("Macintosh HD", volumeFields(free, "/", "disk3s1s1", rootUuid)),
    ...extra,
  ].join(eol);
}

function macosDiskCase(name, note, report) {
  return { name, note, report, expected: macosDiskInput(report) };
}

function buildMacosDiskInput() {
  const frenchLabels = { free: "Libre :", capacity: "Capacité :", mountPoint: "Point de montage :", uuid: "UUID du volume :" };
  return {
    command: ["/usr/sbin/system_profiler", "SPStorageDataType"],
    rule:
      "Split the report at line feeds and trim ASCII white space from each line. Take the first line that ends with ': /System/Volumes/Data'; " +
      "the input is the first UUID-shaped token (8-4-4-4-12 hex digits) in the lines after it, up to the next empty line, in lower case. " +
      "Without such a line, or without a token there, do the same with the first line that ends with ': /'. Otherwise the input is 'empty'. " +
      "A report that could not be read is 'unavailable', as before.",
    cases: [
      macosDiskCase("data_volume", "the update mount is listed first and is not what is hashed", storageReport()),
      macosDiskCase("data_volume_other_free_space", "the same machine after its free space changed: the same input", storageReport({ free: "98.7 GB (98,700,001,280 bytes)" })),
      macosDiskCase("data_volume_without_the_update_mount", "the same machine with no update mount: the same input", storageReport({ updateMount: false })),
      macosDiskCase(
        "data_volume_with_a_disk_image_mounted",
        "another volume in the list changes nothing",
        storageReport({ extra: VOLUME("af205test", ["Free: 7.9 MB (7,913,472 bytes)", "Capacity: 8.3 MB (8,347,648 bytes)", "Mount Point: /Volumes/af205test", "File System: HFS+", `Volume UUID: ${IMAGE_UUID}`]) }),
      ),
      macosDiskCase("data_volume_crlf", "carriage returns are trimmed", storageReport({ eol: "\r\n" })),
      macosDiskCase("root_volume_only", "a system with no data volume: the root volume", storageReport({ updateMount: false, dataUuid: false })),
      macosDiskCase("data_volume_without_a_uuid", "the data volume shows no UUID: the root volume", storageReport({ dataUuid: null })),
      macosDiskCase(
        "labels_in_another_language",
        "made up, not taken from a Mac: only the mount point and the shape of the UUID are read, not the labels",
        ["Stockage :", "", ...VOLUME("Data", volumeFields("113,12 Go (113 124 442 112 octets)", "/System/Volumes/Data", "disk3s5", DATA_UUID, frenchLabels)), ...VOLUME("Macintosh HD", volumeFields("113,12 Go (113 124 442 112 octets)", "/", "disk3s1s1", ROOT_UUID, frenchLabels))].join("\n"),
      ),
      macosDiskCase("lowercase_uuid_in_the_report", "the input is lower case either way", storageReport({ dataUuid: DATA_UUID.toLowerCase() })),
      macosDiskCase(
        "other_hex_before_the_uuid",
        "a token of another shape is not the UUID",
        ["Storage:", "", ...VOLUME("Data", ["Mount Point: /System/Volumes/Data", "Serial: 0123456789ABCDEF0123", `Volume UUID: ${DATA_UUID}`])].join("\n"),
      ),
      macosDiskCase("no_known_mount_point", "only another volume: empty", ["Storage:", "", ...VOLUME("Backup", ["Mount Point: /Volumes/Backup", `Volume UUID: ${IMAGE_UUID}`])].join("\n")),
      macosDiskCase("uuid_only_after_the_blank_line", "the token must be among the volume's own lines", ["Storage:", "", "    Macintosh HD:", "", "      Mount Point: /", "", `      Volume UUID: ${ROOT_UUID}`, ""].join("\n")),
      macosDiskCase("empty_report", "nothing printed: empty", ""),
    ],
  };
}

/**
 * A legacy fingerprint that identifies nothing, for which the SDK refuses to
 * send an HWID (`hwid_override_required`). C# and C++: no network address
 * (none found, or all zeros) and no disk input. Python: `uuid.getnode()`
 * returned its random number, which has the multicast bit (bit 40) set.
 */
const MISSING_DISK_INPUTS = ["empty", "unavailable", "disk-unavailable"];
const missingMac = (mac) => mac === "mac-unavailable" || /^0+$/.test(mac);
export const usableMacDisk = (mac, disk) => !(missingMac(mac) && MISSING_DISK_INPUTS.includes(disk));
export const usableNode = (node) => !/^[0-9a-f]{12}$/.test(node) || (BigInt(`0x${node}`) & (1n << 40n)) === 0n;

function buildUnusable() {
  const macDisk = (name, mac, disk) => ({ name, mac, disk, usable: usableMacDisk(mac, disk) });
  const node = (name, value) => ({ name, node: value, usable: usableNode(value) });
  return {
    code: "hwid_override_required",
    source: "unavailable",
    missingDiskInputs: MISSING_DISK_INPUTS,
    // C# and C++: the network address and the disk input of the fingerprint.
    macDisk: [
      macDisk("no_address_no_disk_output", "mac-unavailable", "empty"),
      macDisk("no_address_no_disk_command", "mac-unavailable", "unavailable"),
      macDisk("no_address_disk_unavailable", "mac-unavailable", "disk-unavailable"),
      macDisk("zero_address_no_disk_output", "000000000000", "empty"),
      macDisk("zero_address_no_disk_command", "000000000000", "unavailable"),
      macDisk("zero_address_disk_unavailable", "000000000000", "disk-unavailable"),
      macDisk("zero_address_with_a_serial", "000000000000", "S3Z9NB0K123456A"),
      macDisk("no_address_with_a_serial", "mac-unavailable", "WD-WCC4N0123456"),
      macDisk("no_address_with_a_volume_uuid", "mac-unavailable", DATA_UUID.toLowerCase()),
      macDisk("address_no_disk_output", "0242ac110002", "empty"),
      macDisk("address_no_disk_command", "a4b1c2d3e4f5", "unavailable"),
      macDisk("address_and_serial", "a4b1c2d3e4f5", "S3Z9NB0K123456A"),
      macDisk("a_serial_that_reads_like_a_word", "000000000000", "empty serial"),
    ],
    // Python: the 12 hex digits of uuid.getnode().
    pythonNode: [
      node("hardware_address", "a4b1c2d3e4f5"),
      node("docker_address", "0242ac110002"),
      node("locally_administered_address", "02a1b2c3d4e5"),
      node("random_number", "01a1b2c3d4e5"),
      node("random_number_all_ones", "ffffffffffff"),
      node("random_number_high_bits", "9b0000000000"),
      node("all_zeros", "000000000000"),
      node("no_address", "mac-unavailable"),
    ],
  };
}

export function build() {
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
    macosDiskInput: buildMacosDiskInput(),
    unusable: buildUnusable(),
  };
}

/** The text of `hwid_vectors.json`. */
export function serialize() {
  return JSON.stringify(build(), null, 2) + "\n";
}

async function main() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const outputPath = path.join(here, "hwid_vectors.json");
  await writeFile(outputPath, serialize(), "utf8");
  console.log(outputPath);
}

// Writes the file only when run as a script, so that the tests can import the
// reference functions.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
