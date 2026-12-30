// expect: old-ok new-error
// finding: TS-TYPEPARAM-REMOVED demo-lib#Box
import type { Box } from "demo-lib";
export const b: Box<string, number> = ["a", 1];
