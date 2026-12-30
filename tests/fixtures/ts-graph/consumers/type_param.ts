// expect: old-ok new-error
// finding: TS-TYPEPARAM-REQUIRED-ADDED demo-lib#Pair
import type { Pair } from "demo-lib";
export const p: Pair<number, string> = [1, "a"];
