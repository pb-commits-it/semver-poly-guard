// expect: old-ok new-error
// finding: TS-ALIAS-TYPE-CHANGED demo-types#Level
import type { Level } from "demo-types";
export const l: Level = "high";
