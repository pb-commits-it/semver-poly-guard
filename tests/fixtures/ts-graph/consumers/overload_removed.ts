// expect: old-ok new-error
// finding: TS-PARAM-REMOVED demo-lib#parse
import { parse } from "demo-lib";
parse("x", true);
