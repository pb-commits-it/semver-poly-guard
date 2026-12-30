// expect: old-ok new-error
// finding: TS-PARAM-TYPE-NARROWED demo-types#Store.get
import { Store } from "demo-types";
declare const s: Store;
declare const k: string;
s.get(k);
