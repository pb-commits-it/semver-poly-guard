// expect: old-ok new-error
// finding: TS-PROP-TYPE-CHANGED demo-types#Store.size
import { Store } from "demo-types";
declare const s: Store;
export const n: number = s.size;
