// Ambient declarations for optional lazily-loaded dependencies not installed by default in the MIT CLI repo.
declare module 'playwright' {
  export interface Request {
    url(): string;
    method(): string;
    headers(): Record<string, string>;
    isNavigationRequest(): boolean;
    frame(): Frame;
    resourceType(): string;
  }
  export interface APIResponse {
    status(): number;
    headers(): Record<string, string>;
    body(): Promise<Buffer>;
    text(): Promise<string>;
  }
  export interface Route {
    request(): Request;
    continue(overrides?: Record<string, unknown>): Promise<void>;
    fetch(options?: Record<string, unknown>): Promise<APIResponse>;
    fulfill(options?: Record<string, unknown>): Promise<void>;
    abort(errorCode?: string): Promise<void>;
  }
  export interface Frame {
    url(): string;
  }
  export interface ConsoleMessage {
    type(): string;
    text(): string;
    location(): { url: string; lineNumber: number; columnNumber: number };
  }
  export interface Response {
    url(): string;
    status(): number;
    headers(): Record<string, string>;
    allHeaders(): Promise<Record<string, string>>;
    headersArray(): Promise<Array<{ name: string; value: string }>>;
    request(): Request;
    text(): Promise<string>;
  }
  export interface Page {
    url(): string;
    mainFrame(): Frame;
    on(event: string, listener: (arg: any) => void): this;
    addInitScript(script: string | ((...args: any[]) => any), arg?: any): Promise<void>;
    goto(url: string, options?: Record<string, unknown>): Promise<Response | null>;
    waitForTimeout(timeout: number): Promise<void>;
    setViewportSize(size: { width: number; height: number }): Promise<void>;
    screenshot(options?: Record<string, unknown>): Promise<Buffer>;
    evaluate<R = any, Arg = any>(pageFunction: string | ((arg: Arg) => R | Promise<R>), arg?: Arg): Promise<R>;
    close(): Promise<void>;
    [key: string]: any;
  }
  export interface BrowserContext {
    newPage(): Promise<Page>;
    route(url: string | RegExp, handler: (route: Route) => Promise<void> | void): Promise<void>;
    request: { fetch(url: string, options?: Record<string, unknown>): Promise<APIResponse> };
    close(): Promise<void>;
    [key: string]: any;
  }
  export interface Browser {
    newContext(options?: Record<string, unknown>): Promise<BrowserContext>;
    newPage(options?: Record<string, unknown>): Promise<Page>;
    close(): Promise<void>;
    [key: string]: any;
  }
  export interface BrowserType {
    launch(options?: Record<string, unknown>): Promise<Browser>;
  }
  export const chromium: BrowserType;
  export const firefox: BrowserType;
  export const webkit: BrowserType;
}

declare module 'vite' {
  export function build(config?: Record<string, unknown>): Promise<unknown>;
}
