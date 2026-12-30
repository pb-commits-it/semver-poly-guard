// expect: old-ok new-error
// finding: TS-PARAM-REMOVED demo-lib#Client.send
import { Client } from "demo-lib";
declare const c: Client;
c.send("d", 3);
