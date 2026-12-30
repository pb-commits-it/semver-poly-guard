// expect: old-ok new-error
// finding: TS-REMOVED-ENTRY demo-lib/extra
// scenarios: bundler node16
import { extra } from "demo-lib/extra";
export const x: number = extra;
