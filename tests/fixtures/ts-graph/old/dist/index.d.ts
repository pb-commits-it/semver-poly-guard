export * from "./shapes";
export { helper as util } from "./util";
export declare function connect(url: string, timeout?: number): Client;
export declare function parse(text: string): object;
export declare function parse(text: string, strict: boolean): object;
export declare class Client {
    constructor(url: string);
    send(data: string, retries?: number): void;
    close(): void;
    name: string;
}
export declare enum Level {
    Low = 0,
    High = 1,
    Max = 2
}
export type Pair<A, B> = [A, B];
export declare namespace tools {
    function trim(s: string): string;
    function pad(s: string): string;
}
export declare const VERSION: string;
export declare class Base {
}
export declare class Shape {
}
export type Box<T, U> = [T, U];
