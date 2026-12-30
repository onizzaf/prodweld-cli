import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function resolveTemplatesDir(): string {
  const localTemplates = path.join(__dirname, 'templates');
  if (fs.existsSync(localTemplates)) {
    return localTemplates;
  }
  const repoTemplates = path.resolve(__dirname, '..', 'packages', 'client-kit', 'templates');
  if (fs.existsSync(repoTemplates)) {
    return repoTemplates;
  }
  throw new Error(
    `ProdWeld client-kit templates directory not found (checked "${localTemplates}" and "${repoTemplates}").`
  );
}

const FILE_MAPPINGS: Array<{ template: string; destRel: string }> = [
  { template: 'prodweld.config.json', destRel: 'prodweld.config.json' },
  { template: 'prodweld-ci.yml', destRel: '.github/workflows/prodweld-ci.yml' },
  { template: 'prodweld-watch.yml', destRel: '.github/workflows/prodweld-watch.yml' },
  { template: 'AUDIT_BLIND_SPOT_LEDGER.md', destRel: 'docs/AUDIT_BLIND_SPOT_LEDGER.md' },
  { template: 'DELIVERY_HANDOFF.md', destRel: 'docs/PROD_WELD_HANDOFF.md' }
];

export interface HandoffVars {
  beforeScore?: string | number;
  beforeGrade?: string;
  afterScore?: string | number;
  afterGrade?: string;
  p0Fixed?: string | number;
  p1Fixed?: string | number;
  regressions?: string | number;
  /** Optional: vendor standalone dist/prodweld.mjs into <target>/.prodweld/prodweld.mjs when available. */
  vendorCli?: boolean;
}

function findStandaloneCliBundle(): string | undefined {
  const candidates = [
    path.resolve(__dirname, '..', '..', 'dist', 'prodweld.mjs'),
    path.resolve(__dirname, '..', 'dist', 'prodweld.mjs'),
    path.resolve(process.cwd(), 'dist', 'prodweld.mjs')
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return undefined;
}

export function installClientKit(targetRepoPath: string, vars: HandoffVars = {}): string[] {
  const templatesDir = resolveTemplatesDir();
  const absTarget = path.resolve(targetRepoPath);
  fs.mkdirSync(absTarget, { recursive: true });
  const written: string[] = [];

  const replacements: Record<string, string> = {
    '{{BEFORE_SCORE}}': String(vars.beforeScore ?? 'Pending baseline'),
    '{{BEFORE_GRADE}}': String(vars.beforeGrade ?? 'N/A'),
    '{{AFTER_SCORE}}': String(vars.afterScore ?? 'Pending finalize'),
    '{{AFTER_GRADE}}': String(vars.afterGrade ?? 'N/A'),
    '{{P0_FIXED}}': String(vars.p0Fixed ?? 0),
    '{{P1_FIXED}}': String(vars.p1Fixed ?? 0),
    '{{REGRESSIONS}}': String(vars.regressions ?? 0)
  };

  for (const mapping of FILE_MAPPINGS) {
    const srcPath = path.join(templatesDir, mapping.template);
    const dstPath = path.join(absTarget, mapping.destRel);
    fs.mkdirSync(path.dirname(dstPath), { recursive: true });

    if (mapping.template === 'DELIVERY_HANDOFF.md') {
      let text = fs.readFileSync(srcPath, 'utf8');
      for (const [token, val] of Object.entries(replacements)) {
        text = text.replaceAll(token, val);
      }
      fs.writeFileSync(dstPath, text, 'utf8');
    } else {
      fs.copyFileSync(srcPath, dstPath);
    }
    written.push(dstPath);
  }

  if (vars.vendorCli) {
    const cliBundle = findStandaloneCliBundle();
    if (cliBundle) {
      const dstCli = path.join(absTarget, '.prodweld', 'prodweld.mjs');
      fs.mkdirSync(path.dirname(dstCli), { recursive: true });
      fs.copyFileSync(cliBundle, dstCli);
      written.push(dstCli);
    }
  }

  return written;
}
