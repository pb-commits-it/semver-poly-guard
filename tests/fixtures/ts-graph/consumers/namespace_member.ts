// expect: old-ok new-error
// finding: TS-REMOVED-EXPORT demo-lib#tools.trim
import { tools } from "demo-lib";
tools.trim(" a ");
