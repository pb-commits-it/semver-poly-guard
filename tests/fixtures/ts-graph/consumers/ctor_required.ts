// expect: old-ok new-error
// finding: TS-PARAM-REQUIRED-ADDED demo-lib#Client
import { Client } from "demo-lib";
new Client("u");
