// expect: old-ok new-error
// finding: TS-PROP-OPTIONAL-CHANGED demo-types#Result.message
import type { Result } from "demo-types";
declare const r: Result;
export const m: string = r.message;
