// expect: old-ok new-error
// finding: TS-REMOVED-EXPORT demo-lib#square
import { square } from "demo-lib";
square(1);
