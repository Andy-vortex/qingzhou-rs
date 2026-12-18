export interface LintProblem {
  file: string;
  line: number;
  message: string;
}

export function stripVars(value: string): string;
export function checkDeclaration(prop: string, value: string): string | null;
export function declarations(css: string): Array<[string, string, number]>;
export function cssChunks(source: string, file: string): Array<{ css: string; offset: number }>;
export function lintSource(source: string, file: string): LintProblem[];
export function lintTokens(css: string): LintProblem[];
export function lintProject(root: string): LintProblem[];
