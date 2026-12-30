// expect: old-ok new-error
// finding: TS-READONLY-ADDED demo-lib#Client.name
import { Client } from "demo-lib";
declare const c: Client;
c.name = "n";
