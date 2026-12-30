// expect: old-ok new-error
// finding: TS-PROP-TYPE-CHANGED demo-types#Result.code
import type { Result } from "demo-types";
declare const r: Result;
export const n: number = r.code;
