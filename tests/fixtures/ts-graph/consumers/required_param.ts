// expect: old-ok new-error
// finding: TS-PARAM-REQUIRED-ADDED demo-lib#connect
import { connect } from "demo-lib";
connect("ws://x");
