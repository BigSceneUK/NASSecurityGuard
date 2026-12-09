import { getSynologyPlaybook } from "./synologyPlaybooks";

/**
 * Extensible NAS Brand Registry.
 *
 * To add support for another NAS brand in the future (e.g. QNAP, TrueNAS, Asustor):
 * 1. Add a new entry to `NAS_BRANDS` below with a unique `id`, `name`, `osName`,
 *    `supported: true`, `systemContext`, and a brand-specific `getPlaybook(category, title)`.
 * 2. Update any brand-specific probes in `src-tauri/src/nas_audit.rs` if needed.
 */
export type NasBrandId = "synology" | (string & {});

export interface NasBrandDefinition {
  id: NasBrandId;
  name: string;
  osName: string;
  description: string;
  supported: boolean;
  systemContext: string;
  getPlaybook: (category: string, title: string) => string;
}

export const NAS_BRANDS: NasBrandDefinition[] = [
  {
    id: "synology",
    name: "Synology",
    osName: "DSM (DiskStation Manager)",
    description: "Synology DiskStation / RackStation running DSM & Docker / Container Manager.",
    supported: true,
    systemContext: "Synology NAS (DSM) & Docker",
    getPlaybook: getSynologyPlaybook,
  },
  // Example placeholder for future contributors:
  // {
  //   id: "qnap",
  //   name: "QNAP",
  //   osName: "QTS / QuTS hero",
  //   description: "QNAP NAS devices running QTS or QuTS hero.",
  //   supported: false,
  //   systemContext: "QNAP NAS (QTS) & Container Station",
  //   getPlaybook: () => "",
  // },
];

export function getNasBrand(id: NasBrandId): NasBrandDefinition {
  return NAS_BRANDS.find((b) => b.id === id) ?? NAS_BRANDS[0];
}
