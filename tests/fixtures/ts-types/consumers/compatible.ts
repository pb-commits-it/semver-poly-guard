// expect: ok
// silent: demo-types#on demo-types#wrap demo-types#scale demo-types#Store.label demo-types#Item demo-types#run demo-types#DEFAULT_LEVEL
import { on, wrap, scale, DEFAULT_LEVEL, Store } from "demo-types";
on((v) => { void v; });
wrap(1).then((x: number) => x + 1);
scale(2);
declare const s: Store;
export const l: string = s.label + DEFAULT_LEVEL;
