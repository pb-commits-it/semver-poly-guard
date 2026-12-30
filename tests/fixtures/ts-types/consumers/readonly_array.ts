// expect: old-ok new-error
// finding: TS-PARAM-TYPE-NARROWED demo-types#each
import { each } from "demo-types";
const xs: readonly string[] = ["a"];
each(xs);
