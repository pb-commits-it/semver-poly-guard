// expect: old-ok new-error
// finding: TS-MEMBER-REMOVED demo-lib#Client.close
import { Client } from "demo-lib";
declare const c: Client;
c.close();
