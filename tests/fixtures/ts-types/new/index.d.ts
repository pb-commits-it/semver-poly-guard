export interface Options {
    name: string;
    retries?: number;
    mode: "fast";
    timeout: number;
}
export interface Result {
    code: number | undefined;
    message?: string;
}
export interface Item {
    id: string;
}
export type Level = "low";
export type Id = string | number;
export declare const DEFAULT_LEVEL: Level;
export declare function run(opts: Options): Result;
export declare function parse(input: string): number;
export declare function find(id: Id): Item | undefined;
export declare function each(items: string[]): void;
export declare function on(cb: (value: string, extra: number) => void): void;
export declare function wrap<T>(value: T): Promise<T>;
export declare function scale(x: number | string): number;
export declare class Store {
    size: number | null;
    label: string;
    get(key: "a" | "b"): string;
}
interface Hidden {
    a: string;
    b: number;
}
export declare function useHidden(h: Hidden): void;
export declare const LIMIT: number | string;
export interface Host {
    read(p: string): string;
    write(p: string): void;
}
