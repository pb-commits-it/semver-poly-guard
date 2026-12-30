// expect: old-ok new-error
// finding: TS-ALIAS-TYPE-CHANGED demo-types#Id
import type { Id } from "demo-types";
declare const id: Id;
export const s: string = id;
