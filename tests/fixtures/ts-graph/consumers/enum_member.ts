// expect: old-ok new-error
// finding: TS-ENUM-MEMBER-REMOVED demo-lib#Level.Max
import { Level } from "demo-lib";
export const l = Level.Max;
