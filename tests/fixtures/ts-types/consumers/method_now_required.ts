// expect: old-ok new-error
// finding: TS-PROP-OPTIONAL-CHANGED demo-types#Host.write
import type { Host } from "demo-types";
export const h: Host = { read: (p: string) => p };
