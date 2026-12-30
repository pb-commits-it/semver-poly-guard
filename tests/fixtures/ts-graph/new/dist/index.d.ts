export * from "./shapes";
export { helper as util } from "./util";
export declare function connect(url: string, timeout: number, mode: string): Client;
export declare function parse(text: string): object;
export declare class Client {
    constructor(url: string, key: string);
    send(data: string): void;
    readonly name: string;
}
export declare enum Level {
    Low = 0,
    High = 5
}
export type Pair<A, B, C> = [A, B, C];
export declare namespace tools {
    function pad(s: string): string;
}
export declare const VERSION: string;
export interface Base {
}
export declare abstract class Shape {
}
export type Box<T> = [T];
export declare function added(): void;
