// expect: old-ok new-error
// finding: TS-RETURN-TYPE-WIDENED demo-types#find
import { find } from "demo-types";
export const id: string = find("x").id;
