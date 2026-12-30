// expect: old-ok new-error
// finding: TS-PARAM-TYPE-NARROWED demo-types#useHidden
import { useHidden } from "demo-types";
useHidden({ a: "x" });
