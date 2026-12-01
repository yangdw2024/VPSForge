export interface PythonRuntime {
  cmd: string;
  prefix: string[];
}

export interface RunOptions {
  stdio?: "inherit" | "pipe" | "ignore";
  cwd?: string;
  env?: NodeJS.ProcessEnv;
}

export function findPython(): PythonRuntime | null;
export function ensureInstalled(python: PythonRuntime): boolean;
export function runVpsForge(args?: string[], options?: RunOptions): number;
