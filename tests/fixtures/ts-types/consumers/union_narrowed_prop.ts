// expect: old-ok new-error
// finding: TS-PROP-TYPE-CHANGED demo-types#Options.mode
import type { Options } from "demo-types";
export const o = { name: "a", mode: "safe" } as const;
declare function take(x: Pick<Options, "mode">): void;
take(o);
