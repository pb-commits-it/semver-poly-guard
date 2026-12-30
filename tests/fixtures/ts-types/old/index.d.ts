export interface Options {
    name: string;
    retries?: number;
    mode: "fast" | "safe";
}
export interface Result {
    code: number;
    message: string;
}
export interface Item {
    id: string;
}
export type Level = "low" | "high";
export type Id = string;
export declare const DEFAULT_LEVEL: Level;
export declare function run(opts: Options): Result;
export declare function parse(input: string | number): number;
export declare function find(id: Id): Item;
export declare function each(items: readonly string[]): void;
export declare function on(cb: (value: string) => void): void;
export declare function wrap<T>(value: T): Promise<T>;
export declare function scale(x: number): number;
export declare class Store {
    size: number;
    label: string;
    get(key: string): string;
}
interface Hidden {
    a: string;
}
export declare function useHidden(h: Hidden): void;
export declare const LIMIT: number;
export interface Host {
    read(p: string): string;
    write?(p: string): void;
}
