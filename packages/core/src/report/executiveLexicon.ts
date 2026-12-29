/**
 * Pure, P7-safe Self-Expanding Executive Hover-Lexicon (`executiveLexicon.ts`).
 * Provides strict Plain-Executive 3-Layer definitions (Plain Meaning, Analogy,
 * Example, Business Impact) across:
 *   - All Forge* compound exploit chains (FORGE_MEGA_AUDITOR_MAP)
 *   - All 9 metallurgical fault archetypes (WELD_FAULT_ARCHETYPES)
 *   - Flagship graduated subsystems, AppSec jargon, Proof-Ladder & WeldBench metrics
 *   - Auto-derived entries for every auditor in AUDITOR_PROPRIETARY_REGISTRY
 *     so newly added auditors auto-register with zero manual drift.
 *
 * Strictly zero Node built-ins, process.*, Buffer.*, or local filesystem paths.
 */
import {
  FORGE_MEGA_AUDITOR_DESCRIPTIONS,
  FORGE_MEGA_AUDITOR_MAP
} from '../runner/compoundChainCorrelator.js';
import {
  AUDITOR_PROPRIETARY_REGISTRY,
  sanitizePublicIdentifier,
  sanitizeTextForWeldShield,
  type AuditorProprietaryMeta
} from './sanitization.js';
import { WELD_FAULT_ARCHETYPES, type WeldFaultKey } from './weldFaults.js';

export type ExecutiveLexiconCategory = 'primary' | 'warning' | 'success';

export interface ExecutiveLexiconEntry {
  slug: string;
  term: string;
  aliases: readonly string[];
  category: ExecutiveLexiconCategory;
  plain: string;
  analogy: string;
  example: string;
  businessImpact: string;
}

export const EXECUTIVE_LEXICON_FORBIDDEN_PATTERNS: readonly RegExp[] = [
  /\bantigravity\b/i,
  /\bgemini\b/i,
  /\bclaude\b/i,
  /\bchatgpt\b/i,
  /\banthropic\b/i,
  /\bopenai\b/i,
  /\bcopilot\b/i,
  /\bcursor\b/i,
  /\btactical-hud\b/i,
  /\btactical hud\b/i,
  /\bweldvisor\b/i,
  /\bhud-ctl\b/i,
  /\bvisor-ctl\b/i,
  /\bsemgrep\b/i,
  /\baxe-core\b/i,
  /\bplaywright\b/i,
  /\bchromium\b/i,
  /\bvitest\b/i,
  /\bnpm audit\b/i,
  /\bmana\b/i,
  /\bdungeon\b/i,
  /\bloot\b/i,
  /\bspell\b/i,
  /\brune\b/i,
  /C:\\Users\\/i,
  /\/Users\/[A-Za-z0-9._-]+\//,
  /\/home\/[A-Za-z0-9._-]+\//
];

function slugify(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

const CORE_EXECUTIVE_ENTRIES: readonly ExecutiveLexiconEntry[] = [
  // Flagship graduated subsystems
  {
    slug: 'arccore',
    term: 'ArcCore',
    aliases: ['arc-core', 'PW-CORE'],
    category: 'primary',
    plain: 'The core inspection engine that coordinates every static, live-surface, and compound-chain check in a single run.',
    analogy: 'Like the master inspector running a structured checklist across foundation, wiring, and plumbing before sign-off.',
    example: 'Running check:release launches ArcCore across both repository source files and the deployed URL.',
    businessImpact: 'Prevents narrow single-check blind spots from producing a false clean bill of health.'
  },
  {
    slug: 'arccontext',
    term: 'ArcContext',
    aliases: ['arc-context', 'PW-CONTEXT', 'ArcContext v2'],
    category: 'primary',
    plain: 'A shared architecture map built once per scan covering routes, auth guards, middleware, database schemas, and edge headers.',
    analogy: 'Like drafting one accurate blueprint of a building so every inspector evaluates doors and locks in context.',
    example: 'ArcContext recognizes when global middleware already protects a route before flagging an individual handler.',
    businessImpact: 'Drastically cuts false alarms while surfacing cross-file risks that isolated line scanners miss.'
  },
  {
    slug: 'arcradar',
    term: 'ArcRadar',
    aliases: ['arc-radar', 'PW-RADAR'],
    category: 'primary',
    plain: 'The forward-looking surface and deprecation scanner that flags stack coverage gaps and aging browser/edge policies.',
    analogy: 'Like a weather radar spotting approaching wear before a roof begins to leak.',
    example: 'ArcRadar marks out-of-lane native languages transparently instead of pretending full-stack coverage exists.',
    businessImpact: 'Keeps scope claims honest and catches breaking web platform changes early.'
  },
  {
    slug: 'weldgate',
    term: 'WeldGate',
    aliases: ['weld-gate', 'PW-GATE'],
    category: 'success',
    plain: 'The pass/fail release policy that blocks deployment when critical defects or active exploit chains remain open.',
    analogy: 'Like a safety interlock that prevents a factory press from firing while the guard door is open.',
    example: 'WeldGate withholds an unqualified Verified Clean badge until every blocking exploit chain is closed.',
    businessImpact: 'Stops avoidable P0 security and revenue bugs from reaching paying customers.'
  },
  {
    slug: 'welddiff',
    term: 'WeldDiff',
    aliases: ['weld-diff', 'PW-DIFF'],
    category: 'success',
    plain: 'A structured before-and-after comparison proving which defects and attack chains were resolved, unchanged, or newly introduced.',
    analogy: 'Like placing two X-rays side by side to confirm a fracture actually healed.',
    example: 'WeldDiff verifies a security fix moved a target from open chains to Chain-Zero without regressions.',
    businessImpact: 'Gives founders and stakeholders verifiable proof of remediation instead of status claims.'
  },
  {
    slug: 'weldbench',
    term: 'WeldBench',
    aliases: ['weld-bench', 'PW-BENCH', 'WeldBench External', 'WeldCorpus v2'],
    category: 'success',
    plain: 'The calibration benchmark that tests every detector against known vulnerable code pairs and clean controls.',
    analogy: 'Like calibrating a smoke alarm with controlled test smoke and clean air so it neither sleeps nor cries wolf.',
    example: 'WeldBench tracks detection rate and false-positive rate with 95% Wilson confidence intervals.',
    businessImpact: 'Replaces unverified marketing claims with reproducible statistical evidence.'
  },
  {
    slug: 'weldshield',
    term: 'WeldShield',
    aliases: ['weld-shield', 'PW-SHIELD'],
    category: 'primary',
    plain: 'The automatic redaction layer that strips secrets, local paths, tokens, and internal references before sharing any report.',
    analogy: 'Like a document redaction stamp that blacks out account numbers before sharing an audit packet.',
    example: 'Exporting a public proof scorecard runs WeldShield so customer credentials never leak.',
    businessImpact: 'Lets teams share proof externally without exposing sensitive infrastructure details.'
  },
  {
    slug: 'weldpatch',
    term: 'WeldPatch',
    aliases: ['weld-patch', 'PW-PATCH', 'WeldPatch v2'],
    category: 'success',
    plain: 'Deterministic code-fix recipes and rollback journals that remediate verified defects and prove the fix passes checks.',
    analogy: 'Like applying a precision-cut steel patch plate with a documented undo plan.',
    example: 'WeldPatch wires a missing auth guard or explicit field select and verifies zero regressions before keeping changes.',
    businessImpact: 'Turns audit findings into safe, reviewable fixes in minutes rather than days.'
  },
  {
    slug: 'weldsupply',
    term: 'WeldSupply',
    aliases: ['weld-supply', 'PW-SUPPLY', 'SBOM'],
    category: 'warning',
    plain: 'Supply-chain bill of materials (CycloneDX) tracking packages, known exploited advisories, and malicious package alerts.',
    analogy: 'Like an ingredient manifest listing every supplier batch inside a finished product.',
    example: 'WeldSupply flags a reachable compromised dependency and marks malicious packages as unconditional blockers.',
    businessImpact: 'Reduces exposure to third-party package compromises and satisfies buyer due-diligence requests.'
  },
  {
    slug: 'weldmcp',
    term: 'WeldMCP',
    aliases: ['weld-mcp', 'PW-MCP'],
    category: 'primary',
    plain: 'A local Model Context Protocol interface that lets AI coding editors run pre-ship security checks and verify fixes directly.',
    analogy: 'Like a live electrical tester plugged right into the workbench so issues are caught while building.',
    example: 'Editors invoke prodweld_guard_edit right after saving a file to catch leaked keys or missing guards immediately.',
    businessImpact: 'Catches defects at edit time when they are cheapest to fix.'
  },
  {
    slug: 'weldchain',
    term: 'WeldChain',
    aliases: ['weld-chain', 'PW-CHAIN'],
    category: 'warning',
    plain: 'The cross-auditor correlation engine that connects separate weaknesses into realistic multi-step attack paths.',
    analogy: 'Like realizing an unlocked side gate plus a propped basement door creates one complete break-in route.',
    example: 'WeldChain links a leaked browser token with an open database policy into a single high-priority chain.',
    businessImpact: 'Focuses engineering time on exploitable combinations instead of noisy isolated warnings.'
  },
  {
    slug: 'weldwatch',
    term: 'WeldWatch',
    aliases: ['weld-watch', 'PW-WATCH'],
    category: 'primary',
    plain: 'Scheduled live drift monitoring that alerts when security headers, certificates, or deployed policies degrade over time.',
    analogy: 'Like a routine perimeter check confirming locks stay secured after every remodel.',
    example: 'WeldWatch catches a missing security header or expired trust badge after a routine hosting change.',
    businessImpact: 'Preserves hardened posture continuously after launch rather than just on audit day.'
  },
  {
    slug: 'weldchaos',
    term: 'WeldChaos',
    aliases: ['weld-chaos', 'PW-CHAOS'],
    category: 'warning',
    plain: 'Opt-in adversarial probing that tests safe inputs, redirects, and edge invariants against an authorized target.',
    analogy: 'Like pressure-testing pipes above normal operating levels before opening a building.',
    example: 'With explicit authorization flags enabled, WeldChaos verifies tenant isolation and harmless reflection behavior.',
    businessImpact: 'Validates that defensive controls hold up under real adversarial requests.'
  },

  // Core AppSec & Web Security terms
  {
    slug: 'idor',
    term: 'IDOR',
    aliases: ['insecure-direct-object-reference', 'authorization-idor'],
    category: 'warning',
    plain: 'Insecure Direct Object Reference — changing an ID in a URL or API call reveals or alters another customer’s record.',
    analogy: 'Like swapping the room number on a hotel keycard request and receiving someone else’s key.',
    example: 'Requesting GET /api/invoices/1042 returns another account’s invoice because ownership is never checked.',
    businessImpact: 'Leads directly to customer data breaches, privacy notifications, and lost trust.'
  },
  {
    slug: 'bola',
    term: 'BOLA',
    aliases: ['broken-object-level-authorization', 'bola-two-token-diff'],
    category: 'warning',
    plain: 'Broken Object-Level Authorization — an API verifies who is signed in, but forgets to verify they own the requested item.',
    analogy: 'Like checking a gym badge at the front door but letting anyone unlock any member’s locker.',
    example: 'User A can read User B’s order details by substituting User B’s order identifier.',
    businessImpact: 'Consistently ranked the top API risk; one oversight exposes every tenant’s records.'
  },
  {
    slug: 'rls',
    term: 'RLS',
    aliases: ['row-level-security', 'database-access-control'],
    category: 'warning',
    plain: 'Row-Level Security — database-enforced rules guaranteeing each user can only read or modify their own rows.',
    analogy: 'Like assigning each tenant a separate locked filing drawer inside the same cabinet.',
    example: 'Enabling RLS on an orders table blocks direct API queries from returning another customer’s rows.',
    businessImpact: 'Creates a hard safety net inside the database even when application code makes a mistake.'
  },
  {
    slug: 'csp',
    term: 'CSP',
    aliases: ['content-security-policy', 'csp-inline-script'],
    category: 'primary',
    plain: 'Content Security Policy — an HTTP response header restricting which scripts, frames, and external origins a browser may run.',
    analogy: 'Like a strict guest list at a door refusing any unapproved script or vendor.',
    example: 'A nonce-based or strict-dynamic CSP blocks injected inline scripts from executing in user browsers.',
    businessImpact: 'Limits the blast radius of cross-site scripting and protects customer sessions.'
  },
  {
    slug: 'ssrf',
    term: 'SSRF',
    aliases: ['server-side-request-forgery', 'ssrf-protection'],
    category: 'warning',
    plain: 'Server-Side Request Forgery — tricking a server into fetching internal or private network addresses on an attacker’s behalf.',
    analogy: 'Like asking a receptionist to walk into the restricted server room and read back whatever is on the screen.',
    example: 'A URL-preview endpoint fetching 169.254.169.254 can expose cloud instance credentials.',
    businessImpact: 'Can turn a minor link-preview feature into full internal network compromise.'
  },
  {
    slug: 'xss',
    term: 'XSS',
    aliases: ['cross-site-scripting', 'xss-injection', 'xss-dom-sink'],
    category: 'warning',
    plain: 'Cross-Site Scripting — untrusted input runs as active code inside another user’s browser session.',
    analogy: 'Like sneaking executable instructions into a form letter so the mailroom runs them automatically.',
    example: 'Rendering unsanitized HTML lets a crafted profile name hijack visitor sessions.',
    businessImpact: 'Enables account takeover, unauthorized actions, and credential theft.'
  },
  {
    slug: 'csrf',
    term: 'CSRF',
    aliases: ['cross-site-request-forgery'],
    category: 'warning',
    plain: 'Cross-Site Request Forgery — a malicious site tricks a signed-in user’s browser into sending an unwanted authenticated request.',
    analogy: 'Like forging a signature on a pre-addressed bank slip while the account holder is logged in nearby.',
    example: 'Missing SameSite cookies or origin checks allow another tab to trigger account changes silently.',
    businessImpact: 'Can change emails, billing details, or delete data without user intent.'
  },
  {
    slug: 'redos',
    term: 'ReDoS',
    aliases: ['regular-expression-dos'],
    category: 'warning',
    plain: 'Regular Expression Denial of Service — a crafted text input causes a poorly structured pattern matcher to stall CPU execution.',
    analogy: 'Like giving a mail sorter an endless loop instruction that freezes the entire line.',
    example: 'Nested quantifiers on a long unvalidated email string hang a single-threaded web worker.',
    businessImpact: 'Takes down API responsiveness with minimal attacker effort.'
  },
  {
    slug: 'pkce',
    term: 'PKCE',
    aliases: ['proof-key-for-code-exchange', 'oauth-pkce'],
    category: 'success',
    plain: 'Proof Key for Code Exchange — a cryptographic handshake preventing intercepted OAuth login codes from being reused.',
    analogy: 'Like sealing a coat-check ticket with a one-time passcode known only to the owner.',
    example: 'Enabling S256 PKCE ensures an attacker who intercepts a redirect URL cannot exchange the code for tokens.',
    businessImpact: 'Hardens sign-in flows on single-page, mobile, and desktop apps.'
  },
  {
    slug: 'jwt',
    term: 'JWT',
    aliases: ['json-web-token', 'jwt-validation'],
    category: 'primary',
    plain: 'JSON Web Token — a signed digital pass carrying a user’s identity and expiry between services.',
    analogy: 'Like a tamper-evident wristband verifying admission without calling the front desk every minute.',
    example: 'Always verify the cryptographic signature, issuer, audience, and expiry before trusting JWT claims.',
    businessImpact: 'Weak JWT validation lets attackers forge admin identities at will.'
  },

  // Proof-Ladder & Chain UX terms
  {
    slug: 'exploit-chain',
    term: 'EXPLOIT CHAIN',
    aliases: ['compound-exploit-chain', 'compound chain'],
    category: 'warning',
    plain: 'Two or more distinct weaknesses that connect together into a single realistic attack sequence.',
    analogy: 'Like matching a stolen spare key with an unlocked alarm box to reach a vault.',
    example: 'A leaked public endpoint plus missing tenant scoping forms a multi-step data-exposure chain.',
    businessImpact: 'Represents immediate real-world risk that should block production sign-off.'
  },
  {
    slug: 'corroborated-1-fix',
    term: 'CORROBORATED (1 FIX)',
    aliases: ['corroborated-root-cause', 'corroborated'],
    category: 'primary',
    plain: 'Multiple auditors spotted the same single underlying bug at the same line — fixing one spot resolves every duplicate alert.',
    analogy: 'Like two smoke detectors ringing because of the same toaster.',
    example: 'When two checks hit the same unguarded route, it counts as one fix rather than a fake multi-step chain.',
    businessImpact: 'Prevents inflated alarm counts and speeds up engineering triage.'
  },
  {
    slug: 'proven',
    term: 'PROVEN',
    aliases: ['live-verified', 'sandbox-poc'],
    category: 'warning',
    plain: 'Confirmed by live request verification or isolated proof-of-concept execution — never awarded by static pattern matching alone.',
    analogy: 'Like turning a key in the lock and watching the door actually open.',
    example: 'A finding reaches PROVEN only after safe verification demonstrates the issue directly.',
    businessImpact: 'Gives teams high confidence to prioritize remediation without guesswork.'
  },
  {
    slug: 'likely',
    term: 'LIKELY',
    aliases: ['symbol-call-reachable', 'static-import-reachable'],
    category: 'warning',
    plain: 'Strongly supported by reachable code paths, dataflow tracking, or import graphs, pending live execution proof.',
    analogy: 'Like seeing a wire connected directly from an exposed switch to a live motor.',
    example: 'A vulnerable function reached from an exported route handler is rated LIKELY.',
    businessImpact: 'Highlights high-probability risks early while staying honest about proof depth.'
  },
  {
    slug: 'hypothesis',
    term: 'HYPOTHESIS',
    aliases: ['semantic-only', 'unverified-hypothesis'],
    category: 'primary',
    plain: 'A plausible static pattern that requires runtime context or manual review to confirm exploitability.',
    analogy: 'Like noticing a suspicious shadow on a blueprint before visiting the job site.',
    example: 'An ambiguous handler without visible middleware wiring starts as a HYPOTHESIS for triage.',
    businessImpact: 'Keeps audit reports candid and prevents crying wolf on uncertain findings.'
  },
  {
    slug: 'keystone-chain-breaker',
    term: 'Keystone Chain-Breaker',
    aliases: ['keystone', 'keystone-fix', 'min-cut-keystone'],
    category: 'success',
    plain: 'The single highest-leverage fix that breaks the maximum number of open attack chains with minimal code change.',
    analogy: 'Like reinforcing the center arch stone that stabilizes an entire bridge.',
    example: 'Adding one shared auth guard in middleware can sever several downstream exploit chains simultaneously.',
    businessImpact: 'Delivers the largest risk reduction per engineering hour spent.'
  },
  {
    slug: 'scopecoveragetier',
    term: 'ScopeCoverageTier',
    aliases: ['FULL_IN_LANE', 'HYBRID_IN_LANE_WITH_NOTE', 'EDGE_URL_ONLY', 'PARTIAL_STACK_OUT_OF_LANE'],
    category: 'primary',
    plain: 'Honest classification of how well a repository matches ProdWeld’s web, edge, serverless, and AI/MCP coverage lane.',
    analogy: 'Like a mechanic clearly stating whether they inspected the full car or just the exterior.',
    example: 'A repository dominated by out-of-lane native languages receives PARTIAL_STACK_OUT_OF_LANE instead of an unqualified badge.',
    businessImpact: 'Protects buyer trust by never claiming inspection depth that was not performed.'
  },

  // WeldBench Statistical Metrics
  {
    slug: 'wilson-95-ci',
    term: 'Wilson 95% CI',
    aliases: ['wilson-ci', '95% Wilson CI', 'wilson-score-interval'],
    category: 'primary',
    plain: 'A statistically reliable 95% confidence range for detection and false-positive percentages, accurate even on small samples or 0%/100% outcomes.',
    analogy: 'Like stating a poll result with its honest margin of error rather than pretending 100% certainty.',
    example: '0 false positives out of 100 clean controls yields a 95% Wilson upper bound of 3.7%, not an overstated absolute zero.',
    businessImpact: 'Prevents cherry-picked percentages from overstating real-world reliability.'
  },
  {
    slug: 'tpr',
    term: 'TPR',
    aliases: ['true-positive-rate', 'recall', 'sensitivity'],
    category: 'success',
    plain: 'True Positive Rate (Recall) — the percentage of real planted vulnerabilities that the engine successfully caught.',
    analogy: 'Like the share of real smoke tests that triggered the alarm.',
    example: 'Catching 100 out of 100 known vulnerable cases equals a 100.0% TPR.',
    businessImpact: 'Measures how reliably the engine finds defects that actually matter.'
  },
  {
    slug: 'fpr',
    term: 'FPR',
    aliases: ['false-positive-rate'],
    category: 'warning',
    plain: 'False Positive Rate — the percentage of clean, safe controls incorrectly flagged as broken.',
    analogy: 'Like how often a smoke alarm rings while making plain toast.',
    example: 'Flagging 0 out of 100 fixed controls equals a 0.0% observed FPR.',
    businessImpact: 'Low FPR keeps developers trusting alerts instead of muting them.'
  },
  {
    slug: 'mcc',
    term: 'MCC',
    aliases: ['matthews-correlation-coefficient'],
    category: 'primary',
    plain: 'Matthews Correlation Coefficient — a balanced -1 to +1 score combining true hits, misses, and false alarms evenly.',
    analogy: 'Like a fair grading rubric that cannot be gamed by always answering yes or always answering no.',
    example: 'An MCC of +1.00 reflects perfect separation; values display N/A when either class has fewer than 5 samples.',
    businessImpact: 'Prevents inflated accuracy scores on lopsided test suites.'
  },
  {
    slug: 'youden-j',
    term: 'Youden J',
    aliases: ['youden-index', 'youden'],
    category: 'primary',
    plain: 'Combined detection quality score calculated as True Positive Rate minus False Positive Rate (-1 to +1).',
    analogy: 'Like net score combining shots made minus costly penalties.',
    example: 'A detector catching 95% of bugs with 5% false alarms earns a Youden J of 0.90.',
    businessImpact: 'Summarizes whether rule upgrades genuinely improve signal rather than just adding noise.'
  },
  {
    slug: 'brier-score',
    term: 'Brier Score',
    aliases: ['brier'],
    category: 'primary',
    plain: 'Mean squared error of confidence probabilities — lower values (closer to 0.00) mean predicted confidence matches reality.',
    analogy: 'Like scoring a weather forecaster on whether days predicted at 80% rain actually rained 80% of the time.',
    example: 'A Brier Score near 0 indicates sharp, well-calibrated probability estimates.',
    businessImpact: 'Ensures risk confidence labels reflect real-world likelihood rather than guesswork.'
  },
  {
    slug: 'bss',
    term: 'BSS',
    aliases: ['brier-skill-score'],
    category: 'primary',
    plain: 'Brier Skill Score — shows how much better probability predictions perform compared to simply guessing the average rate.',
    analogy: 'Like grading a forecast against always predicting tomorrow looks like the seasonal average.',
    example: 'Positive BSS values mean confidence scores add meaningful decision power.',
    businessImpact: 'Confirms calibration models genuinely beat naive baselines.'
  },
  {
    slug: 'adaptive-ece',
    term: 'adaptive-ECE',
    aliases: ['ece', 'expected-calibration-error'],
    category: 'primary',
    plain: 'Adaptive Expected Calibration Error — measures the average gap between stated confidence and observed real-world outcome rates.',
    analogy: 'Like checking whether claims labeled 90% certain truly come true nine times out of ten.',
    example: 'Equal-mass adaptive bins avoid distorted error estimates when scores cluster near the top.',
    businessImpact: 'Keeps confidence ratings trustworthy across every risk tier.'
  }
];

const FAULT_ANALOGY_MAP: Readonly<Record<WeldFaultKey, string>> = {
  porosity: 'Like tiny air pockets inside a steel weld that quietly let leaks seep through.',
  'cold-lap': 'Like metal layers pressed together without fusing, leaving an easy seam to pry open.',
  'arc-blow': 'Like a welding arc pulled off course, scorching the wrong spot.',
  'burn-through': 'Like melting straight through the sheet metal beneath a checkout counter.',
  undercut: 'Like a thin notch carved along the outer border that weakens the entire wall.',
  'slag-inclusion': 'Like trapped debris embedded inside a beam from a bad raw-material batch.',
  'stress-crack': 'Like a hairline fracture that splits open under heavy customer traffic.',
  misalignment: 'Like two frames bolted slightly crooked so doors stick or go off-screen.',
  'scale-drift': 'Like slow surface rust reducing visibility and compatibility over time.'
};

const FAULT_IMPACT_MAP: Readonly<Record<WeldFaultKey, string>> = {
  porosity: 'Exposes credentials, customer details, or internal configuration to unauthorized viewers.',
  'cold-lap': 'Lets unauthorized users read, modify, or impersonate accounts across tenant boundaries.',
  'arc-blow': 'Enables code execution, data tampering, or unintended backend requests.',
  'burn-through': 'Causes direct revenue loss, spoofed subscriptions, or payment compliance gaps.',
  undercut: 'Weakens browser and network perimeter defenses against cross-origin attacks.',
  'slag-inclusion': 'Introduces compromised dependencies or creates false confidence in failing checks.',
  'stress-crack': 'Leads to outages, sluggish responses, or inconsistent data under load.',
  misalignment: 'Blocks mobile or assistive-tech users and hurts conversion and accessibility compliance.',
  'scale-drift': 'Reduces search/AI discoverability and causes gradual runtime compatibility failures.'
};

function buildForgeEntries(): ExecutiveLexiconEntry[] {
  const entries: ExecutiveLexiconEntry[] = [];
  for (const [chainType, identity] of Object.entries(FORGE_MEGA_AUDITOR_MAP)) {
    const desc = FORGE_MEGA_AUDITOR_DESCRIPTIONS[chainType];
    const slug = slugify(identity.megaAuditorName);
    entries.push({
      slug,
      term: identity.megaAuditorName,
      aliases: [identity.megaAuditorCode, chainType],
      category: 'warning',
      plain: `${desc?.title ?? identity.megaAuditorName} — ${desc?.description ?? 'Correlated multi-step compound exploit chain.'}`,
      analogy: 'Like combining two separate structural gaps into one direct path to a high-value asset.',
      example: `${identity.megaAuditorName} (${identity.megaAuditorCode}) groups correlated findings so teams break the whole chain at once.`,
      businessImpact: 'Surfaces compound risks whose combined impact is far greater than any single warning alone.'
    });
  }
  return entries;
}

function buildFaultEntries(): ExecutiveLexiconEntry[] {
  return Object.values(WELD_FAULT_ARCHETYPES).map((fault) => ({
    slug: slugify(fault.code),
    term: fault.name,
    aliases: [fault.code, fault.key, fault.category],
    category: fault.key === 'scale-drift' ? 'primary' : 'warning',
    plain: `${fault.category} — ${fault.description}`,
    analogy: FAULT_ANALOGY_MAP[fault.key],
    example: `Findings classified under ${fault.code} share the ${fault.category.toLowerCase()} risk family.`,
    businessImpact: FAULT_IMPACT_MAP[fault.key]
  }));
}

function inferFaultKeyForAuditor(meta: AuditorProprietaryMeta): WeldFaultKey {
  const text = `${meta.name} ${meta.rationale}`.toLowerCase();
  if (/\b(?:secret|env|dotfile|pii|privacy|consent|storage|cache)\b/.test(text)) return 'porosity';
  if (/\b(?:stripe|billing|webhook|payment|checkout|refund)\b/.test(text)) return 'burn-through';
  if (/\b(?:rls|firestore|auth|oauth|jwt|session|idor|tenant|extension)\b/.test(text)) return 'cold-lap';
  if (/\b(?:sql|command|xss|ssrf|sandbox|template|llm|mcp|injection|upload)\b/.test(text)) return 'arc-blow';
  if (/\b(?:cors|csp|hsts|header|host|websocket|iac|terraform|cloudflare)\b/.test(text)) return 'undercut';
  if (/\b(?:cve|sbom|supply|lockfile|workflow|actions|docker|ci|test)\b/.test(text)) return 'slag-inclusion';
  if (/\b(?:a11y|wcag|contrast|tap|mobile|responsive|canvas|svg|video|interaction)\b/.test(text)) return 'misalignment';
  if (/\b(?:seo|sitemap|robots|llms|deprecated|manifest|sync|email|spf|dmarc)\b/.test(text)) return 'scale-drift';
  return 'stress-crack';
}

function buildAuditorEntries(existingBySlug: Map<string, ExecutiveLexiconEntry>): ExecutiveLexiconEntry[] {
  const entries: ExecutiveLexiconEntry[] = [];
  for (const [auditorId, meta] of Object.entries(AUDITOR_PROPRIETARY_REGISTRY)) {
    const safeAliasId = sanitizePublicIdentifier(auditorId);
    const slug = slugify(meta.name);
    const existing = existingBySlug.get(slug);
    if (existing) {
      const merged = new Set(existing.aliases);
      merged.add(safeAliasId);
      merged.add(meta.code);
      (existing as { aliases: readonly string[] }).aliases = [...merged];
      continue;
    }
    const faultKey = inferFaultKeyForAuditor(meta);
    const fault = WELD_FAULT_ARCHETYPES[faultKey];
    const entry: ExecutiveLexiconEntry = {
      slug,
      term: meta.name,
      aliases: [safeAliasId, meta.code],
      category: meta.scope === 'url' ? 'primary' : 'warning',
      plain: sanitizeTextForWeldShield(meta.rationale, { rewriteToolNames: true }),
      analogy: FAULT_ANALOGY_MAP[faultKey],
      example: `${meta.name} (${meta.code}) runs automatically as part of ${meta.scope === 'url' ? 'live-surface' : 'repository'} inspection (${fault.category}).`,
      businessImpact: FAULT_IMPACT_MAP[faultKey]
    };
    existingBySlug.set(slug, entry);
    entries.push(entry);
  }
  return entries;
}

let cachedEntries: readonly ExecutiveLexiconEntry[] | null = null;
let cachedLookup: Map<string, ExecutiveLexiconEntry> | null = null;

function ensureLexicon(): {
  entries: readonly ExecutiveLexiconEntry[];
  lookup: Map<string, ExecutiveLexiconEntry>;
} {
  if (cachedEntries && cachedLookup) {
    return { entries: cachedEntries, lookup: cachedLookup };
  }
  const combined: ExecutiveLexiconEntry[] = [
    ...CORE_EXECUTIVE_ENTRIES.map((e) => ({ ...e, aliases: [...e.aliases] })),
    ...buildForgeEntries(),
    ...buildFaultEntries()
  ];
  const bySlug = new Map(combined.map((e) => [e.slug, e]));
  combined.push(...buildAuditorEntries(bySlug));

  const lookup = new Map<string, ExecutiveLexiconEntry>();
  for (const entry of combined) {
    lookup.set(entry.slug.toLowerCase(), entry);
    lookup.set(entry.term.toLowerCase(), entry);
    lookup.set(slugify(entry.term), entry);
    for (const alias of entry.aliases) {
      lookup.set(alias.toLowerCase(), entry);
      lookup.set(slugify(alias), entry);
    }
  }

  cachedEntries = combined;
  cachedLookup = lookup;
  return { entries: combined, lookup };
}

/**
 * Returns all canonical Plain-Executive lexicon entries (hand-authored core +
 * all Forge* chains + all PW-FLT-* fault archetypes + auto-derived auditors).
 */
export function getExecutiveLexiconEntries(): readonly ExecutiveLexiconEntry[] {
  return ensureLexicon().entries;
}

/**
 * Looks up an executive lexicon entry by slug, term, alias, auditor ID, or PW-* code.
 */
export function lookupExecutiveTerm(termOrSlug: string): ExecutiveLexiconEntry | undefined {
  if (!termOrSlug) return undefined;
  const trimmed = termOrSlug.trim();
  if (!trimmed) return undefined;
  const { lookup } = ensureLexicon();
  const safe = sanitizePublicIdentifier(trimmed);
  return (
    lookup.get(trimmed.toLowerCase()) ??
    lookup.get(slugify(trimmed)) ??
    lookup.get(safe.toLowerCase()) ??
    lookup.get(slugify(safe))
  );
}
