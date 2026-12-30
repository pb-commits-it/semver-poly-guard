// expect: old-ok new-error
// finding: TS-PARAM-TYPE-NARROWED demo-types#parse
import { parse } from "demo-types";
parse(1);
