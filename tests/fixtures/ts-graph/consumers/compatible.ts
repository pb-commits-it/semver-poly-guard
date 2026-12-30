// expect: ok
// silent: demo-lib#circle demo-lib#util demo-lib#VERSION demo-lib#tools.pad
import { circle, util, VERSION, tools } from "demo-lib";
circle(1);
util();
export const v: string = VERSION + tools.pad("x");
