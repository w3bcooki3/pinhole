/**
 * Command-line entry point. `run()` takes argv and an IO object and returns an
 * exit code, so tests can drive it without spawning processes.
 *
 * Exit codes:
 *   0  success (and, with --fail-on, no finding at or above that severity)
 *   1  usage or input error
 *   2  --fail-on threshold reached
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { gunzipSync } from 'node:zlib';
import { analyzeExposure, ingest, normalize, SEVERITY_ORDER, sniffBinary, SnapshotError } from '@pinhole/engine';
import type { Severity, Snapshot } from '@pinhole/engine';
import { formatExposureText } from './format-text.js';
import { analyzeBlastRadius, assertChanges, ChangeError, diffSnapshots, DriftError, mapTerraformPlan, PlanError } from '@pinhole/engine';
import { diffMarkdown, diffText, newAtOrAbove, tfPlanMarkdown, tfPlanNewAtOrAbove, tfPlanText } from './drift.js';
import { exposureMarkdown, exposureSarif } from './formats.js';
import type { Change } from '@pinhole/engine';
import { across, acrossText, blastText, canText, fixesFor, fixText, hygiene, hygieneText, LookupError, plan, planText, shortcutChanges, whatIf, whatIfText } from './advanced.js';
import { VERSION } from './version.js';
import { egress, egressFailsAt, egressMarkdown, egressText } from './egress.js';
import { savings, savingsMarkdown, savingsText } from './savings.js';
import { onPremFailsAt, onPremMarkdown, onPremText } from './onprem.js';
import { privateLinkFailsAt, privateLinkMarkdown, privateLinkText } from './privatelink.js';
import { analyzeOnPrem, analyzeOnPremBlast, analyzePrivateLink } from '@pinhole/engine';
import { policyCheck, policyFailsAt, policyMarkdown, policyText, readPolicy } from './policy.js';
import { applyChanges, diffPolicy, findMinCut, PolicyError } from '@pinhole/engine';

export interface Io {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
}

const USAGE = `pinhole ${VERSION}: what can reach what in an AWS network

Usage:
  pinhole collect  [--profile NAME] [--region REGION[,REGION...]] [--out FILE | --out-dir DIR]
  pinhole exposure SNAPSHOT [--format text|json|sarif|markdown] [--min-severity LEVEL]
                              [--fail-on LEVEL] [--verbose]
  pinhole can      SNAPSHOT --from WHO --to WHO [--port N [--fix]] [--protocol tcp|udp|icmp]
  pinhole blast    SNAPSHOT [SNAPSHOT...] [--depth N] [--min-severity LEVEL] [--fail-on LEVEL]
  pinhole fix      SNAPSHOT [--plan [--policy POLICY.json]] [--min-severity LEVEL] [--all]
  pinhole hygiene  SNAPSHOT [--fail-on LEVEL]
  pinhole egress   SNAPSHOT [--format text|json|markdown] [--min-severity LEVEL]
                            [--fail-on LEVEL] [--verbose]
  pinhole savings  SNAPSHOT [--format text|json|markdown] [--fail-over USD]
  pinhole onprem   SNAPSHOT [--format text|json|markdown] [--min-severity LEVEL]
                            [--fail-on LEVEL] [--verbose]
  pinhole privatelink SNAPSHOT [--format text|json|markdown] [--min-severity LEVEL]
                            [--fail-on LEVEL] [--verbose]
  pinhole whatif   SNAPSHOT [--revoke SGR-ID]... [--remove-nacl ACL#ingress#N]...
                            [--remove-public-ip IP]... [--changes FILE.json]
  pinhole diff     OLD NEW [--format text|json|markdown] [--fail-on LEVEL]
  pinhole plan     SNAPSHOT PLAN.json [--format text|json|markdown] [--fail-on LEVEL]
                            [--policy POLICY.json]
  pinhole policy   SNAPSHOT POLICY.json [--format text|json|markdown] [--fail-on LEVEL]
                            [--verbose]
  pinhole validate SNAPSHOT
  pinhole --version | --help

Every analysis command also takes --format text|json.

SNAPSHOT is a file the collector or CloudShell script wrote. It can also be
plain AWS CLI JSON output, one file per describe command, given together
(pinhole exposure vpcs.json subnets.json sgs.json ...); UTF-16 files from
PowerShell and gzip files are read too.

collect   Reads the network configuration of one account, in one or more
          regions, with read-only describe calls and writes one snapshot file
          per region. Uses the standard AWS credential chain, or --profile.
exposure  Reports every interface and load balancer listener reachable from
          the internet, highest risk first, with the exact path and rules.
          --format sarif writes SARIF 2.1.0 for GitHub code scanning;
          --format markdown writes a table for tickets and pull requests.
can       Whether one resource can reach another, and on which services.
          WHO is an interface ID, instance ID, private IP, instance Name tag,
          a public IP, "internet", or an address on-premises (reached over
          Site-to-Site VPN or Direct Connect). Without --port, lists every
          service. With --port and --fix, a blocked connection comes with
          the fewest changes that make it work (security group rules,
          network ACL entries, routes), each verified by evaluating the
          path again, and any internet exposure they would open.
blast     What an attacker reaches after taking over each internet-exposed
          resource, moving on through remote administration services, and
          the smallest set of rules that cuts every path to the crown jewels
          (tag them pinhole:crown-jewel=true or with a data classification).
          Given several snapshots, it also joins those linked by a VPC
          peering connection or transit gateway and follows chains from one
          account or Region into another, with a plan to cut them.
fix       For each finding, the smallest verified change that closes it, as
          AWS CLI commands. With --plan, the fewest changes, in order, that
          close every critical and high exposure and attack chain, each
          checked for the internal traffic it would break. --policy keeps
          every connection the policy's require rules need working.
          Nothing is run; review and run the commands yourself.
egress    What each server can send to the internet: which addresses and
          ports, through which gateway (internet gateway, NAT gateway,
          firewall) and as which public address. A server that holds data
          and can send anything anywhere is flagged as an exfiltration path.
savings   Network resources that cost money and serve nothing: Elastic IPs
          attached to nothing, public IPs nothing reaches or sends from,
          NAT gateways no route uses, load balancers with nothing behind
          them. Also per-gigabyte costs worth checking: S3 through a NAT
          gateway with no (free) gateway endpoint, a NAT gateway in another
          zone. Each finding says why, from the analysis, and how to fix it.
          --fail-over exits 2 when the unused total passes that many USD a
          month.
onprem    What clients on-premises can reach over Site-to-Site VPN and
          Direct Connect: the links, the on-premises networks AWS routes to
          each, and every server and port reachable from them, with the
          addresses that work and the path, and the attack chains that
          start from a host on-premises that is taken over. On-premises
          routers and firewalls are not visible to AWS and are assumed to
          pass.
privatelink
          Who can reach this account's services through AWS PrivateLink:
          the principals allowed on each endpoint service (every AWS
          account, with or without approval), the endpoints connected,
          which consumer addresses the load balancer lets in and which
          targets they reach. Also VPC endpoints whose policy allows
          anything, and endpoints to other accounts' services.
hygiene   Redundant, shadowed, stale, unused and overly broad rules,
          including rules that several others cover together, the smallest
          equivalent rule set for each group, and rules near AWS quotas.
whatif    Exposure and attack chains before and after proposed changes.
diff      What changed between two snapshots of one account and region:
          new and closed internet exposure and attack chains, and the rule,
          route and address changes behind them. --fail-on exits 2 when
          anything new or wider is at or above LEVEL.
policy    Checks your own rules: what must never be reachable (from the
          internet, directly or through attack chains, or between groups of
          resources) and what must always be. Every failure comes with the
          connection, its path and the rules that let it through or the hop
          that blocks it. See docs/policy.md for the format.
plan      What a Terraform plan would do to internet exposure and attack
          chains, before it is applied. PLAN.json is the output of
          "terraform show -json PLANFILE". Changes that cannot be placed
          exactly are listed as not analysed, never guessed.
validate  Loads a snapshot and prints what it contains and any warnings.

LEVEL is one of: ${SEVERITY_ORDER.join(', ')}.
`;

/** Where notes about the input go (comments removed, secrets removed, a file cut short by paging): standard error, so piped output stays clean. */
let note: (text: string) => void = () => {};

/** Reads files into snapshots: Pinhole snapshots, or plain AWS CLI output assembled into one (see ingest in the engine). */
function readSnapshots(paths: string[]): Snapshot[] {
  return readNamed(paths).map((s) => s.snapshot);
}

/** The same, with a name for each snapshot (the file, or the files it was assembled from). */
function readNamed(paths: string[]): { snapshot: Snapshot; name: string }[] {
  const inputs = paths.map((path) => {
    let bytes: Uint8Array;
    try {
      bytes = readFileSync(path);
    } catch (e) {
      throw new SnapshotError(`Cannot read ${path}: ${(e as Error).message}`);
    }
    if (sniffBinary(bytes) === 'gzip') {
      try {
        bytes = gunzipSync(bytes, { maxOutputLength: 1_000_000_000 });
      } catch (e) {
        throw new SnapshotError(`${path} looks gzip-compressed but cannot be decompressed: ${(e as Error).message}`);
      }
    }
    return { name: path, bytes };
  });
  const r = ingest(inputs);
  for (const n of r.notes) note(`note: ${n}\n`);
  if (r.errors.length) throw new SnapshotError(r.errors.join('\n'));
  return r.snapshots.map((s) => ({ snapshot: s.snapshot, name: s.sources.length === 1 ? s.sources[0]! : s.name }));
}

function readSnapshot(path: string): Snapshot {
  const all = readSnapshots([path]);
  if (all.length !== 1) throw new SnapshotError(`${path} holds ${all.length} snapshots; this command takes one. Split them into separate files.`);
  return all[0]!;
}

function severityArg(value: string | undefined, flag: string): Severity | undefined {
  if (value === undefined) return undefined;
  if (!(SEVERITY_ORDER as string[]).includes(value)) throw new UsageError(`${flag} must be one of ${SEVERITY_ORDER.join(', ')}`);
  return value as Severity;
}

class UsageError extends Error {}

async function cmdCollect(args: string[], io: Io): Promise<number> {
  const { values } = parseArgs({ args, options: { profile: { type: 'string' }, region: { type: 'string' }, out: { type: 'string' }, 'out-dir': { type: 'string' } }, strict: true });
  const given = values.region ?? process.env.AWS_REGION ?? process.env.AWS_DEFAULT_REGION;
  if (!given) throw new UsageError('No Region: pass --region or set AWS_REGION.');
  const regions = [...new Set(given.split(',').map((r) => r.trim()).filter(Boolean))];
  for (const r of regions) if (!/^[a-z]{2}(-[a-z]+)+-\d{1,2}$/.test(r)) throw new UsageError(`"${r}" is not a Region name, e.g. us-east-1.`);
  if (regions.length > 1 && values.out) throw new UsageError('--out names one file; with several Regions use --out-dir.');
  const dir = values['out-dir'] ?? '.';
  // Imported lazily so the analysis commands never load the AWS SDK.
  const { collectSnapshot, sdkSender } = await import('@pinhole/collector');
  let failed = 0;
  for (const region of regions) {
    io.stderr(`Collecting ${region} (read-only)...\n`);
    try {
      const snap = await collectSnapshot(sdkSender({ region, ...(values.profile ? { profile: values.profile } : {}) }), {
        region,
        toolVersion: VERSION,
        onProgress: (m) => io.stderr(`  ${m}\n`),
      });
      const out = values.out ?? join(dir, `pinhole-snapshot-${snap.accountId ?? 'unknown'}-${region}.json`);
      writeFileSync(out, `${JSON.stringify(snap, null, 2)}\n`, { mode: 0o600 });
      io.stderr(`Wrote ${out}\n`);
      if (snap.errors?.length) {
        io.stderr(`warning: ${snap.errors.length} API call(s) failed in ${region}; see "errors" in the snapshot:\n`);
        for (const e of snap.errors) io.stderr(`  ${e.api}: ${e.message}\n`);
      }
    } catch (e) {
      // One region failing (for example, not enabled in the account) does not stop the others.
      failed++;
      io.stderr(`error: ${region}: ${(e as Error).message}\n`);
    }
  }
  if (regions.length > 1) io.stderr(`${regions.length - failed} of ${regions.length} regions collected.\n`);
  return failed ? 1 : 0;
}

function cmdExposure(args: string[], io: Io): number {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      format: { type: 'string', default: 'text' },
      'min-severity': { type: 'string' },
      'fail-on': { type: 'string' },
      verbose: { type: 'boolean', default: false },
    },
    strict: true,
  });
  if (!positionals.length) throw new UsageError('exposure takes a snapshot file.');
  const minSeverity = severityArg(values['min-severity'], '--min-severity');
  const failOn = severityArg(values['fail-on'], '--fail-on');
  const fmt = values.format;
  if (fmt !== 'text' && fmt !== 'json' && fmt !== 'sarif' && fmt !== 'markdown') throw new UsageError('--format must be text, json, sarif or markdown');

  const all = readSnapshots(positionals);
  if (all.length !== 1) throw new UsageError(`exposure takes one snapshot; these files hold ${all.length}.`);
  const snap = all[0]!;
  const report = analyzeExposure(normalize(snap));
  if (fmt === 'sarif') {
    io.stdout(exposureSarif(report, snap, positionals[0]!, VERSION, minSeverity));
  } else if (fmt === 'markdown') {
    io.stdout(exposureMarkdown(report, snap, minSeverity));
  } else if (fmt === 'json') {
    const min = SEVERITY_ORDER.indexOf(minSeverity ?? 'info');
    const findings = report.findings.filter((f) => SEVERITY_ORDER.indexOf(f.severity) <= min);
    io.stdout(
      `${JSON.stringify(
        {
          tool: { name: 'pinhole', version: VERSION },
          snapshot: { accountId: snap.accountId, region: snap.region, collectedAt: snap.collectedAt, source: snap.source },
          summary: Object.fromEntries(SEVERITY_ORDER.map((s) => [s, report.findings.filter((f) => f.severity === s).length])),
          stats: report.stats,
          findings,
          ...(report.endpoints ? { endpoints: report.endpoints.filter((f) => SEVERITY_ORDER.indexOf(f.severity) <= min) } : {}),
          warnings: report.warnings,
        },
        null,
        2,
      )}\n`,
    );
  } else {
    io.stdout(safeForTerminal(formatExposureText(report, snap, { verbose: values.verbose ?? false, ...(minSeverity ? { minSeverity } : {}) })));
  }
  if (failOn) {
    const limit = SEVERITY_ORDER.indexOf(failOn);
    const hits = [...report.findings, ...(report.endpoints ?? [])].filter((f) => SEVERITY_ORDER.indexOf(f.severity) <= limit).length;
    if (hits > 0) {
      io.stderr(`${hits} finding(s) at or above ${failOn}.\n`);
      return 2;
    }
  }
  return 0;
}

const FORMAT = { format: { type: 'string', default: 'text' } } as const;
function snapshotModel(positionals: string[], cmd: string) {
  if (!positionals.length) throw new UsageError(`${cmd} takes a snapshot file.`);
  // Several files are allowed when together they make one snapshot (plain AWS CLI output, one file per describe command).
  const all = readSnapshots(positionals);
  if (all.length !== 1) throw new UsageError(`${cmd} takes one snapshot; these files hold ${all.length}.`);
  return normalize(all[0]!);
}
function checkFormat(f: string | undefined): 'text' | 'json' {
  if (f !== 'text' && f !== 'json') throw new UsageError('--format must be text or json');
  return f;
}
const json = (v: unknown) => `${JSON.stringify(v, null, 2)}\n`;

function cmdCan(args: string[], io: Io): number {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, strict: true, options: { ...FORMAT, from: { type: 'string' }, to: { type: 'string' }, port: { type: 'string' }, protocol: { type: 'string', default: 'tcp' }, fix: { type: 'boolean', default: false } } });
  const format = checkFormat(values.format);
  if (!values.from || !values.to) throw new UsageError('can needs --from and --to.');
  if (values.fix && values.port === undefined) throw new UsageError('--fix needs --port: it repairs one connection.');
  const port = values.port === undefined ? undefined : Number(values.port);
  if (port !== undefined && (!Number.isInteger(port) || port < 0 || port > 65535)) throw new UsageError('--port must be 0-65535.');
  const r = canText(snapshotModel(positionals, 'can'), values.from, values.to, values.protocol ?? 'tcp', port, values.fix ?? false);
  io.stdout(format === 'json' ? json(r.json) : safeForTerminal(r.text));
  return 0;
}

function cmdBlast(args: string[], io: Io): number {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, strict: true, options: { ...FORMAT, depth: { type: 'string', default: '3' }, 'max-pairs': { type: 'string' }, 'min-severity': { type: 'string' }, 'fail-on': { type: 'string' } } });
  const format = checkFormat(values.format);
  const depth = Number(values.depth);
  if (!Number.isInteger(depth) || depth < 1 || depth > 6) throw new UsageError('--depth must be 1-6.');
  const failOn = severityArg(values['fail-on'], '--fail-on');
  const minSeverity = severityArg(values['min-severity'], '--min-severity') ?? 'info';
  const opts = { maxDepth: depth, ...(values['max-pairs'] ? { maxPairs: Number(values['max-pairs']) } : {}) };
  const fails = (list: { severity: Severity }[]) => !!failOn && list.some((c) => SEVERITY_ORDER.indexOf(c.severity) <= SEVERITY_ORDER.indexOf(failOn));
  if (!positionals.length) throw new UsageError('blast takes one or more snapshot files.');
  // Plain AWS CLI output in several files makes one snapshot; snapshot files are one each.
  const named = readNamed(positionals);
  if (named.length === 1) {
    const model = normalize(named[0]!.snapshot);
    const exposure = analyzeExposure(model);
    const report = analyzeBlastRadius(model, exposure, opts);
    const cut = findMinCut(model, exposure, report);
    io.stdout(format === 'json' ? json({ ...report, crownJewels: cut.jewels, cut }) : safeForTerminal(blastText(report, minSeverity, cut)));
    return fails(report.chains) ? 2 : 0;
  }
  // Several snapshots: each on its own, then the chains that cross between linked ones.
  const inputs = named.map(({ snapshot: snap, name: file }) => ({ file, key: snap.accountId && snap.region ? `${snap.accountId} ${snap.region}` : file, model: normalize(snap) }));
  const keys = new Set<string>();
  for (const i of inputs) {
    if (keys.has(i.key)) i.key = i.file;
    keys.add(i.key);
  }
  const each = inputs.map((i) => ({ key: i.key, report: analyzeBlastRadius(i.model, analyzeExposure(i.model), opts) }));
  const res = across(inputs, depth);
  if (format === 'json') io.stdout(json({ snapshots: each, ...res }));
  else io.stdout(safeForTerminal([...each.map((x) => `== ${x.key}\n${blastText(x.report, minSeverity)}`), acrossText(res, minSeverity)].join('\n')));
  return fails([...each.flatMap((x) => x.report.chains), ...res.across.flatMap((a) => a.chains)]) ? 2 : 0;
}

function cmdFix(args: string[], io: Io): number {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, strict: true, options: { ...FORMAT, 'min-severity': { type: 'string' }, all: { type: 'boolean', default: false }, plan: { type: 'boolean', default: false }, policy: { type: 'string' } } });
  const format = checkFormat(values.format);
  if (values.policy && !values.plan) throw new UsageError('--policy goes with --plan.');
  if (values.plan) {
    // A policy's require rules are traffic the plan must keep working.
    const policy = values.policy ? readPolicy(values.policy) : undefined;
    const required = policy ? { ...policy, rules: policy.rules.filter((r) => r.require) } : undefined;
    const protect = required?.rules.length ? (m: Parameters<typeof policyCheck>[0]) => policyCheck(m, required).results.reduce((n, r) => n + r.violations.length, 0) : undefined;
    const p = plan(snapshotModel(positionals, 'fix'), protect);
    io.stdout(format === 'json' ? json(p) : safeForTerminal(planText(p)));
    return 0;
  }
  const list = fixesFor(snapshotModel(positionals, 'fix'), severityArg(values['min-severity'], '--min-severity') ?? 'high');
  io.stdout(format === 'json' ? json(list.map(({ finding, fixes }) => ({ finding, fixes }))) : safeForTerminal(fixText(list, values.all ?? false)));
  return 0;
}

function cmdHygiene(args: string[], io: Io): number {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, strict: true, options: { ...FORMAT, 'fail-on': { type: 'string' } } });
  const format = checkFormat(values.format);
  const failOn = severityArg(values['fail-on'], '--fail-on');
  const model = snapshotModel(positionals, 'hygiene');
  const list = hygiene(model);
  io.stdout(format === 'json' ? json(list) : safeForTerminal(hygieneText(list)));
  return failOn && list.some((h) => SEVERITY_ORDER.indexOf(h.severity) <= SEVERITY_ORDER.indexOf(failOn)) ? 2 : 0;
}

function cmdEgress(args: string[], io: Io): number {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, strict: true, options: { ...FORMAT, 'min-severity': { type: 'string' }, 'fail-on': { type: 'string' }, verbose: { type: 'boolean', default: false } } });
  const format = values.format;
  if (format !== 'text' && format !== 'json' && format !== 'markdown') throw new UsageError('--format must be text, json or markdown');
  const min = severityArg(values['min-severity'], '--min-severity') ?? 'info';
  const failOn = severityArg(values['fail-on'], '--fail-on');
  const r = egress(snapshotModel(positionals, 'egress'));
  if (format === 'json') io.stdout(json({ tool: { name: 'pinhole', version: VERSION }, ...r }));
  else if (format === 'markdown') io.stdout(egressMarkdown(r, min));
  else io.stdout(safeForTerminal(egressText(r, min, values.verbose ?? false)));
  if (failOn && egressFailsAt(r, failOn)) {
    io.stderr(`${egressFailsAt(r, failOn)} outbound finding(s) at or above ${failOn}.\n`);
    return 2;
  }
  return 0;
}

function cmdSavings(args: string[], io: Io): number {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, strict: true, options: { ...FORMAT, 'fail-over': { type: 'string' } } });
  const format = values.format;
  if (format !== 'text' && format !== 'json' && format !== 'markdown') throw new UsageError('--format must be text, json or markdown');
  const limit = values['fail-over'] === undefined ? undefined : Number(values['fail-over']);
  if (limit !== undefined && !(limit >= 0)) throw new UsageError('--fail-over must be a number of US dollars, e.g. 20');
  const r = savings(snapshotModel(positionals, 'savings'));
  if (format === 'json') io.stdout(json({ tool: { name: 'pinhole', version: VERSION }, ...r }));
  else if (format === 'markdown') io.stdout(savingsMarkdown(r));
  else io.stdout(safeForTerminal(savingsText(r)));
  if (limit !== undefined && r.unusedMonthly > limit) {
    io.stderr(`Unused network resources cost about $${r.unusedMonthly.toFixed(2)} a month, over $${limit}.\n`);
    return 2;
  }
  return 0;
}

function cmdOnPrem(args: string[], io: Io): number {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, strict: true, options: { ...FORMAT, 'min-severity': { type: 'string' }, 'fail-on': { type: 'string' }, verbose: { type: 'boolean', default: false } } });
  const format = values.format;
  if (format !== 'text' && format !== 'json' && format !== 'markdown') throw new UsageError('--format must be text, json or markdown');
  const min = severityArg(values['min-severity'], '--min-severity') ?? 'info';
  const failOn = severityArg(values['fail-on'], '--fail-on');
  const model = snapshotModel(positionals, 'onprem');
  const r = analyzeOnPrem(model);
  const blast = analyzeOnPremBlast(model, r);
  if (format === 'json') io.stdout(json({ tool: { name: 'pinhole', version: VERSION }, ...r, chains: blast.chains }));
  else if (format === 'markdown') io.stdout(onPremMarkdown(r, min));
  else io.stdout(safeForTerminal(onPremText(r, min, values.verbose ?? false, blast)));
  const fails = failOn ? onPremFailsAt(r, failOn) + blast.chains.filter((c) => SEVERITY_ORDER.indexOf(c.severity) <= SEVERITY_ORDER.indexOf(failOn)).length : 0;
  if (failOn && fails) {
    io.stderr(`${fails} on-premises finding(s) and attack chain(s) at or above ${failOn}.\n`);
    return 2;
  }
  return 0;
}

function cmdPrivateLink(args: string[], io: Io): number {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, strict: true, options: { ...FORMAT, 'min-severity': { type: 'string' }, 'fail-on': { type: 'string' }, verbose: { type: 'boolean', default: false } } });
  const format = values.format;
  if (format !== 'text' && format !== 'json' && format !== 'markdown') throw new UsageError('--format must be text, json or markdown');
  const min = severityArg(values['min-severity'], '--min-severity') ?? 'info';
  const failOn = severityArg(values['fail-on'], '--fail-on');
  const r = analyzePrivateLink(snapshotModel(positionals, 'privatelink'));
  if (format === 'json') io.stdout(json({ tool: { name: 'pinhole', version: VERSION }, ...r }));
  else if (format === 'markdown') io.stdout(privateLinkMarkdown(r, min));
  else io.stdout(safeForTerminal(privateLinkText(r, min, values.verbose ?? false)));
  if (failOn && privateLinkFailsAt(r, failOn)) {
    io.stderr(`${privateLinkFailsAt(r, failOn)} PrivateLink finding(s) at or above ${failOn}.\n`);
    return 2;
  }
  return 0;
}

function cmdWhatIf(args: string[], io: Io): number {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    strict: true,
    options: { ...FORMAT, revoke: { type: 'string', multiple: true }, 'remove-nacl': { type: 'string', multiple: true }, 'remove-public-ip': { type: 'string', multiple: true }, changes: { type: 'string' } },
  });
  const format = checkFormat(values.format);
  const model = snapshotModel(positionals, 'whatif');
  const changes: Change[] = shortcutChanges(model, values.revoke ?? [], values['remove-nacl'] ?? [], values['remove-public-ip'] ?? []);
  if (values.changes) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(values.changes, 'utf8'));
    } catch (e) {
      throw new UsageError(`Cannot read ${values.changes}: ${(e as Error).message}`);
    }
    try {
      assertChanges(parsed);
    } catch (e) {
      throw new UsageError(`${values.changes}: ${(e as Error).message}`);
    }
    changes.push(...parsed);
  }
  if (!changes.length) throw new UsageError('whatif needs at least one change.');
  const d = whatIf(model, changes);
  io.stdout(format === 'json' ? json(d) : safeForTerminal(whatIfText(d)));
  return 0;
}

function cmdDiff(args: string[], io: Io): number {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, strict: true, options: { ...FORMAT, 'fail-on': { type: 'string' } } });
  if (positionals.length !== 2) throw new UsageError('diff takes two snapshot files: the older one first.');
  const format = values.format;
  if (format !== 'text' && format !== 'json' && format !== 'markdown') throw new UsageError('--format must be text, json or markdown');
  const failOn = severityArg(values['fail-on'], '--fail-on');
  const [oldFile, newFile] = positionals as [string, string];
  const a = readSnapshot(oldFile);
  const b = readSnapshot(newFile);
  const d = diffSnapshots(normalize(a), normalize(b));
  const before = { file: oldFile, ...(a.collectedAt ? { collectedAt: a.collectedAt } : {}) };
  const after = { file: newFile, ...(b.collectedAt ? { collectedAt: b.collectedAt } : {}) };
  if (format === 'json') io.stdout(json({ tool: { name: 'pinhole', version: VERSION }, before, after, ...d }));
  else if (format === 'markdown') io.stdout(diffMarkdown(d, before, after));
  else io.stdout(safeForTerminal(diffText(d, before, after)));
  if (failOn) {
    const n = newAtOrAbove(d, failOn);
    if (n > 0) {
      io.stderr(`${n} new or wider exposure(s) or attack chain(s) at or above ${failOn}.\n`);
      return 2;
    }
  }
  return 0;
}

function cmdPolicy(args: string[], io: Io): number {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, strict: true, options: { ...FORMAT, 'fail-on': { type: 'string' }, verbose: { type: 'boolean', default: false } } });
  if (positionals.length !== 2) throw new UsageError('policy takes a snapshot file and a policy file.');
  const format = values.format;
  if (format !== 'text' && format !== 'json' && format !== 'markdown') throw new UsageError('--format must be text, json or markdown');
  const failOn = severityArg(values['fail-on'], '--fail-on');
  const [snapFile, policyFile] = positionals as [string, string];
  const policy = readPolicy(policyFile);
  const r = policyCheck(normalize(readSnapshot(snapFile)), policy);
  if (format === 'json') io.stdout(json({ tool: { name: 'pinhole', version: VERSION }, snapshot: snapFile, policy: policyFile, ...r }));
  else if (format === 'markdown') io.stdout(policyMarkdown(r));
  else io.stdout(safeForTerminal(policyText(r, values.verbose ?? false)));
  if (failOn) {
    const n = policyFailsAt(r, failOn);
    if (n > 0) {
      io.stderr(`${n} policy rule(s) at or above ${failOn} fail.\n`);
      return 2;
    }
  }
  return 0;
}

function cmdPlan(args: string[], io: Io): number {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, strict: true, options: { ...FORMAT, 'fail-on': { type: 'string' }, policy: { type: 'string' } } });
  if (positionals.length !== 2) throw new UsageError('plan takes a snapshot file and a plan file (terraform show -json PLANFILE > plan.json).');
  const format = values.format;
  if (format !== 'text' && format !== 'json' && format !== 'markdown') throw new UsageError('--format must be text, json or markdown');
  const failOn = severityArg(values['fail-on'], '--fail-on');
  const [snapFile, planFile] = positionals as [string, string];
  const model = normalize(readSnapshot(snapFile));
  let raw: unknown;
  try {
    const text = readFileSync(planFile, 'utf8');
    if (text.length > 500_000_000) throw new Error('the file is larger than 500 MB');
    raw = JSON.parse(text);
  } catch (e) {
    throw new PlanError(`Cannot read ${planFile}: ${(e as Error).message}`);
  }
  const mapping = mapTerraformPlan(model, raw);
  const check = { mapping, exposure: whatIf(model, mapping.changes) };
  // With a policy: which rules the plan would start to break, and which it fixes.
  const policyFile = values.policy;
  const policy = policyFile ? (() => {
    const p = readPolicy(policyFile);
    return diffPolicy(policyCheck(model, p), policyCheck(applyChanges(model, mapping.changes), p));
  })() : undefined;
  if (format === 'json') io.stdout(json({ tool: { name: 'pinhole', version: VERSION }, snapshot: snapFile, plan: planFile, ...check, ...(policy ? { policy } : {}) }));
  else if (format === 'markdown') io.stdout(tfPlanMarkdown(check, model) + (policy ? policyDiffText(policy, true) : ''));
  else io.stdout(safeForTerminal(tfPlanText(check, model, snapFile, planFile) + (policy ? policyDiffText(policy, false) : '')));
  if (failOn) {
    const broken = (policy ?? []).filter((x) => x.added.length && SEVERITY_ORDER.indexOf(x.severity) <= SEVERITY_ORDER.indexOf(failOn)).length;
    if (broken > 0) {
      io.stderr(`The plan breaks ${broken} policy rule(s) at or above ${failOn}.\n`);
      return 2;
    }
    const n = tfPlanNewAtOrAbove(check, failOn);
    if (n > 0) {
      io.stderr(`The plan opens ${n} new or wider exposure(s) or attack chain(s) at or above ${failOn}.\n`);
      return 2;
    }
  }
  return 0;
}

function policyDiffText(d: ReturnType<typeof diffPolicy>, md: boolean): string {
  const lines: string[] = ['', md ? '#### Policy' : 'Policy:'];
  if (!d.length) lines.push(md ? 'No policy rule changes.' : '  No policy rule changes.');
  for (const x of d) {
    if (x.added.length) lines.push(`${md ? '- **breaks**' : '  BREAKS'} ${x.id} (${x.severity}): ${x.added.slice(0, 3).map((v) => v.detail).join('; ')}${x.added.length > 3 ? `; and ${x.added.length - 3} more` : ''}`);
    if (x.resolved.length) lines.push(`${md ? '- fixes' : '  fixes '} ${x.id}: ${x.resolved.length} violation(s) resolved`);
  }
  return `${lines.join('\n')}\n`;
}

function cmdValidate(args: string[], io: Io): number {
  const { positionals } = parseArgs({ args, allowPositionals: true, options: {}, strict: true });
  if (!positionals.length) throw new UsageError('validate takes a snapshot file.');
  const named = readNamed(positionals);
  if (named.length !== 1) throw new UsageError(`validate takes one snapshot; these files hold ${named.length}.`);
  const snap = named[0]!.snapshot;
  const file = named[0]!.name;
  const m = normalize(snap);
  const lines = [
    `Snapshot ${file}: schema ${snap.schemaVersion}, account ${snap.accountId ?? 'unknown'}, Region ${snap.region ?? 'unknown'}, source ${snap.source ?? 'unknown'}`,
    `  ${m.vpcs.size} VPCs, ${m.subnets.size} subnets, ${m.routeTables.size} route tables, ${m.nacls.size} network ACLs`,
    `  ${m.securityGroups.size} security groups, ${m.enis.size} network interfaces, ${m.instances.size} instances`,
    `  ${m.peerings.size} peering connections, ${m.transitGateways.size} transit gateways, ${m.tgwRouteTables.size} TGW route tables`,
    `  ${m.loadBalancers.size} load balancers, ${m.listeners.length} listeners, ${m.targetGroups.size} target groups`,
  ];
  const report = analyzeExposure(m);
  if (report.warnings.length) {
    lines.push(`Warnings (${report.warnings.length}):`);
    for (const w of report.warnings) lines.push(`  - [${w.code}] ${w.message}`);
  } else {
    lines.push('No warnings.');
  }
  io.stdout(`${lines.join('\n')}\n`);
  return 0;
}

/**
 * Snapshot text (tags, names) is untrusted. Escape sequences in it could move
 * the cursor or rewrite earlier lines in a terminal, so control characters
 * other than newline and tab are shown as U+FFFD.
 */
export function safeForTerminal(text: string): string {
  // eslint-disable-next-line no-control-regex
  return text.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, '\ufffd');
}

export async function run(argv: string[], io: Io): Promise<number> {
  const [cmd, ...rest] = argv;
  note = (text) => io.stderr(safeForTerminal(text));
  try {
    switch (cmd) {
      case undefined:
      case 'help':
      case '--help':
      case '-h':
        io.stdout(USAGE);
        return cmd === undefined ? 1 : 0;
      case '--version':
      case '-v':
        io.stdout(`${VERSION}\n`);
        return 0;
      case 'collect':
        return await cmdCollect(rest, io);
      case 'exposure':
        return cmdExposure(rest, io);
      case 'validate':
        return cmdValidate(rest, io);
      case 'can':
        return cmdCan(rest, io);
      case 'blast':
        return cmdBlast(rest, io);
      case 'fix':
        return cmdFix(rest, io);
      case 'hygiene':
        return cmdHygiene(rest, io);
      case 'egress':
        return cmdEgress(rest, io);
      case 'savings':
        return cmdSavings(rest, io);
      case 'onprem':
        return cmdOnPrem(rest, io);
      case 'privatelink':
        return cmdPrivateLink(rest, io);
      case 'whatif':
        return cmdWhatIf(rest, io);
      case 'diff':
        return cmdDiff(rest, io);
      case 'plan':
        return cmdPlan(rest, io);
      case 'policy':
        return cmdPolicy(rest, io);
      default:
        throw new UsageError(`Unknown command "${cmd}".`);
    }
  } catch (e) {
    if (e instanceof LookupError || e instanceof ChangeError || e instanceof DriftError || e instanceof PlanError || e instanceof PolicyError) {
      io.stderr(`error: ${e.message}\n`);
      return 1;
    }
    if (e instanceof UsageError || e instanceof SnapshotError || (e as { code?: string }).code?.startsWith('ERR_PARSE_ARGS')) {
      io.stderr(`error: ${(e as Error).message}\n\n${e instanceof UsageError || (e as { code?: string }).code ? USAGE : ''}`);
      return 1;
    }
    io.stderr(`error: ${(e as Error).message ?? String(e)}\n`);
    return 1;
  }
}
