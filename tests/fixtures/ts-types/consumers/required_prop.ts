// expect: old-ok new-error
// finding: TS-PROP-REQUIRED-ADDED demo-types#Options.timeout
import type { Options } from "demo-types";
export const o: Options = { name: "a", mode: "fast" };
