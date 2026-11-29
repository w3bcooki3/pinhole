# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Load balancers behind CloudFront: when a load balancer is a CloudFront origin and its
  security group lets other internet addresses in as well as CloudFront's origin-facing
  prefix list, the finding says CloudFront and its web ACL (WAF) can be skipped, and is
  at least medium. Only CloudFront's addresses: said so. A secret header CloudFront adds
  that every forwarding rule requires counts as protection. The collector and the
  CloudShell script read distributions with `cloudfront:ListDistributions` (one global
  call), keeping origin header names and never their values. Fixture 20.
- Application Load Balancer listeners that sign visitors in (`authenticate-oidc`,
  `authenticate-cognito`) before forwarding are one step less severe and name the
  identity provider; rules that forward without signing in are counted and keep the
  severity. A listener that only redirects or answers itself is information only.
  `pinhole drift` shows a listener that gained or lost its sign-in.
- API Gateway APIs and Lambda function URLs are analysed: doors into the account that
  no security group guards. Every exposure report now has a section on them (text,
  Markdown, JSON and SARIF, rule `pinhole/endpoint`), and the console a page, *APIs
  and function URLs*. For each REST, HTTP and WebSocket API and each function URL:
  the routes anyone may call without authorization, the ones that need only an API
  key, who the resource policy lets in (everyone, address ranges, or only through a VPC
  endpoint), whether the execute-api address is off, and where open routes lead:
  through a VPC link to a load balancer and its targets, evaluated like any load
  balancer's, or into a function that runs in a VPC. `--fail-on` counts them, and
  `pinhole drift` names a route that lost its authorization or a policy that changed.
  The collector and the CloudShell script read them with `lambda:ListFunctions`,
  `ListFunctionUrlConfigs` and `GetPolicy`, and `apigateway:GET` limited to the paths
  needed (never API keys or authorizers). Lambda environment variables, which
  `ListFunctions` returns, and API Gateway stage variables are dropped at once and
  never written. Fixture 19 covers ten endpoints.
- Classic Load Balancers are analysed. The collector and the CloudShell script read
  them (`elasticloadbalancing:DescribeLoadBalancers`, already in the policy, and the
  new `DescribeInstanceHealth`), and so does plain `aws elb describe-load-balancers`
  output. Each listener is checked from the internet through the load balancer's
  security groups and network ACLs, then from its nodes to every registered
  instance, like an Application Load Balancer. Findings are named `CLB <name>`.
  Before, they were only listed as not analysed. Fixture 18 covers an HTTP listener,
  a forgotten SSH pass-through listener, a blocked instance and an internal one.
- A security group that allows a prefix list whose entries are not in the snapshot
  now raises `prefix-list-entries-missing` instead of reporting nothing for it.
- Reading input: a new reader in the engine, used by the console and the
  CLI, loads Pinhole snapshots and also plain AWS CLI JSON output (one file
  per describe command, assembled into one snapshot per account and Region,
  with what is missing named), UTF-16 files from PowerShell, UTF-8 with a
  byte order mark, gzip, several snapshots in one file, and JSON with
  comments or trailing commas. Every other kind of file gets a message
  saying what it looks like and what to load instead; invalid JSON says the
  line and column. VPN tunnel keys and anything that looks like a
  credential are removed from every input first.
- Saved in this browser: loaded snapshots, the policy and your progress
  (the page you were on, filters, selections, simulator changes, the last
  reachability question) survive a refresh and a later visit, for your
  snapshots and the sample separately (IndexedDB and local storage on the
  device; nothing is uploaded). Removing a snapshot moves it to a new Trash
  page, with Undo; it can be restored for 30 days, or deleted sooner. Two
  open tabs follow each other.
- Data and storage page: every snapshot kept, with its size; how much
  storage the browser allows and how much is free, with a warning below
  50 MB; a plain message with the sizes when a snapshot cannot be kept
  because storage is full (it stays loaded and is marked Not kept); asking
  the browser not to clear the data; a backup file of every snapshot that
  Pinhole reads back; and Delete everything.
- Why it exists: a short explanation in the README, the documentation and
  the console's start page of why reading the configuration or the logs
  yourself does not answer what the internet can reach.
- Sample data you control: remove it (the console then opens on an empty
  start page with Load, Connect and View sample), bring it back, or reset
  what you changed in it. The sample is one made-up company with one name
  per account, an Elastic IP list in every snapshot so the savings checks
  run everywhere, and collection times moved to just before each visit, so
  it never carries an out-of-date warning.
- Savings: network resources that cost money and serve nothing, from the
  same snapshot, without billing access. Elastic IPs attached to nothing;
  public IPs that no internet address reaches and that send nothing out;
  NAT gateways no route table in use points to; load balancers with nothing
  behind them. Each comes with its monthly cost (us-east-1 list prices) and
  the AWS CLI commands to remove it. Per-gigabyte costs are listed for
  checking: S3 through a NAT gateway with no gateway endpoint (free), and a
  NAT gateway in another Availability Zone. `pinhole savings`, with
  `--fail-over USD` for scheduled checks, and a Savings page in the console
  with the monthly total on the dashboard. The collector and the CloudShell
  script now read Elastic IPs (`ec2:DescribeAddresses`, 36 read-only
  actions). Fixture 17.
- Outbound: what each server can send to the internet, through an internet
  gateway (as its public IP) or a NAT gateway (as the gateway's Elastic IP),
  with the security group, routes, firewalls and network ACLs of both subnets,
  and replies on the NAT gateway's and the server's ports. Data stores that
  can send any port anywhere are flagged as exfiltration paths. `pinhole
  egress`, the console's Outbound page, and policies with `"to": "internet"`.
  Fixture 14.
- On-premises networks over Site-to-Site VPN and Direct Connect: virtual
  private gateways (with ingress routing) and transit gateway VPN and Direct
  Connect gateway attachments are followed in both directions, with replies
  required to come back over the same link. The on-premises networks are the
  ranges AWS routes to each link. `pinhole onprem`, the console's
  On-premises page, `pinhole can` and the query page with on-premises
  addresses, and policies with `"from": "onprem"`. The collector and the
  CloudShell script read VPN gateways and connections with two new read-only
  permissions, and keep only state, routes and tunnel status: the tunnel
  keys never reach the snapshot. Fixture 15.
- AWS PrivateLink, from both sides. For each endpoint service the account
  provides: who may connect (every AWS account, with or without approval,
  or named principals), which endpoints are connected and from which
  accounts and Regions, which consumer addresses each Network Load
  Balancer listener lets in (no security groups, or security groups not
  applied to PrivateLink traffic, means any), and which targets they reach,
  evaluated from the load balancer's own address. For the account's own
  endpoints: endpoint policies that allow everything (on S3 and DynamoDB, a
  way to copy data to any account), endpoints to other accounts' services,
  and who can use them. `pinhole privatelink` and the console's PrivateLink
  page. Three new read-only permissions. Fixture 16.
- Attack chains from on-premises: if a host in an on-premises network is
  taken over, which servers it gets a foothold on over VPN or Direct
  Connect, and what it reaches from there. In `pinhole onprem`, the
  On-premises page, and policies with `"from": "onprem", "indirect": true`.
- Repair: `pinhole can --port N --fix` and the console's query page say,
  for a blocked connection, the fewest changes that make it work (security
  group rules from the source's own group, network ACL entries numbered
  before the entry that denies, routes over the peering connection, transit
  gateway, VPN gateway, NAT gateway or internet gateway that already
  connects the two ends), each verified by evaluating the path again, with
  AWS CLI commands, notes on shared groups and tables, and any internet
  exposure the changes would open.
- Network Firewall rule hygiene: rules that never decide anything because
  earlier rules, alone or together, decide all of their traffic first, in
  the order the stateless and stateful engines apply them (strict or
  default action order). Redundant rules (same action), shadowed rules
  (a different action; a drop hidden behind a pass is medium), rules that
  match nothing, empty groups and unreadable rules, in `pinhole hygiene`
  and the Rule hygiene page. Checked against brute force.
- AWS Network Firewall and Gateway Load Balancer appliances in the path.
  Routes to firewall and appliance endpoints are followed: ingress routing on
  the internet gateway, replies through the firewall, east-west inspection,
  and centralised inspection through a transit gateway. Network Firewall
  policies are evaluated per connection and per client port: stateless rules
  for the request and the reply, stateful 5-tuple rules, Suricata rules and
  domain lists in default or strict order with the strict default actions,
  rule group overrides and variables. Asymmetric routing through a firewall is
  reported as blocked. Rules that match on content, and third-party
  appliances whose rules are not visible, are followed and marked with a
  caveat on the path and the finding, never hidden. The collector and the
  CloudShell script read firewalls, policies and rule groups with four new
  read-only permissions. Fixtures 12 (firewall at the internet edge) and 13
  (inspection VPC behind a transit gateway), and a differential test against
  a separate firewall reference.
- Fixes say what they break inside the network. Every candidate fix is
  checked, exactly, for the connections it would cut into and out of the
  interfaces it touches. Losing a load balancer's targets, a health check or a
  connection granted by a security group reference is a break; traffic allowed
  only by an address range is listed as a cut. Fixes that break nothing are
  marked safe, and the planner weighs breaks against what a step closes.
- Least-privilege fixes. A rule open to the internet can be rewritten to the
  security groups (or addresses) of exactly the interfaces that use it today;
  on an attack chain, everyone except the attacker's foothold.
- A proof of the fix plan's size. A lower bound from the goals each candidate
  can touch, then a search of every smaller set of candidates, pruned by
  monotonicity. The plan says when it is proved the fewest changes, or how
  many are needed at least.
- Network policies: deny and require rules over groups of resources chosen
  by tags, names, security groups, subnets, VPCs or IDs. Deny from the
  internet covers load balancer targets and, with `indirect`, attack chains.
  `pinhole policy`, `pinhole plan --policy` (what a Terraform plan would
  break) and `pinhole fix --plan --policy` (keep required traffic working),
  and a Policies page in the console. Tags are now kept on instances,
  subnets, VPCs and security groups.
- Crown jewels and the smallest cut. Tag targets with `pinhole:crown-jewel`
  or a data classification, or let chain targets stand in; chains to them rank
  first. `pinhole blast` and the Blast radius page show the fewest rules whose
  removal cuts every attack path to them: a weighted minimum cut, pruned and
  verified by re-analysis.
- Rule cleanup in `pinhole hygiene` and the console: rules several others
  cover together, rules another attached group covers everywhere, network ACL
  entries earlier entries decide, the smallest equivalent rule set per group
  (checked cell by cell), and quota warnings.
- Differential testing: random networks checked against an independent
  packet-at-a-time reference evaluator on every run.
- Terraform plans: IPv6 security group rules, network ACL entries and routes
  are checked like IPv4 ones. New resource types: route table and main route
  table associations, network ACL associations, internet gateways and their
  attachments, and load balancer listeners. An internet gateway the plan
  creates gets a placeholder ID, so a route to it in the same plan is checked;
  a second gateway on a VPC is refused, as AWS refuses it.
- Attack chains across accounts and Regions. Snapshots linked by a VPC
  peering connection or a transit gateway are joined, and chains are followed
  from one into the other with the same exact analysis on both sides,
  including security group references across the link where AWS allows them.
  `pinhole blast` takes several snapshots; the console adds an "Across
  accounts" view to Blast radius, and the dashboard plan and report include
  it. Snapshots that are linked but share other resource IDs are not merged,
  and the reason is shown.
- Documentation site, published with the console at `/docs/`: what Pinhole
  is, how it works, quick start, collection and permissions, the console, the
  command line, CI and Terraform, concepts, accuracy, limitations, a
  comparison with AWS's own tools, and questions. Searchable, light and dark,
  and usable on any screen size. Every example output is produced by running
  the CLI on the fixtures when the site is built, and a test checks it.
  The console links to it from the sidebar.
- IPv6 on dual-stack load balancers. Every listener of an internet-facing
  ALB or NLB with IP address type `dualstack` or
  `dualstack-without-public-ipv4` is analysed for IPv6 clients, exactly, with
  its targets checked from the load balancer nodes. NLBs without security
  groups are handled. The demo includes a dual-stack ALB.
- Fixture 11: two accounts peered, with a chain into each of a database and an
  SSH host, and a cache that has no route back.

### Changed
- The console has a tab icon.
- The console works on every screen size, from small phones (320 px) to
  very wide monitors: every page has been checked at 320, 375, 768, 1024,
  1440 and 2560 px with no horizontal overflow. Phones and tablets get a
  menu button instead of a scrolling row of links; tables on phones become
  labelled cards; very wide screens keep pages at a readable width. The
  sidebar lists every page, grouped (Policies, Outbound, On-premises and
  PrivateLink were only reachable through search), and search finds pages
  by other words ("vpn", "egress", "onprem"). The query page switches to the
  snapshot that holds the names typed. The demo includes on-premises and
  PrivateLink scenarios.
- The Policies page leads with the answer (how many rules fail, across how
  many snapshots) and shows one card per rule, written out in words, with
  the snapshots where it fails and where it holds; the JSON editor is folded
  away until needed. Outbound lists one row per server instead of one per
  protocol. Graphs refit when their box changes size and never enlarge past
  100%, so nothing is cut off at the edge; on phones the lateral-movement
  graph is laid out top to bottom. Coverage describes what this version
  models today.
- Accessibility: all text meets WCAG AA contrast in light and dark themes,
  every clickable row and graph node can be reached and opened from the
  keyboard with a visible focus ring, headings and landmarks are in order,
  and animations stop when the system asks for reduced motion. The console
  follows the system's dark setting until a theme is chosen. The dashboard
  states its summary in sentences, with the counts as links.
- Large networks: attack chains, the fix plan, crown jewel cuts and fix
  checks evaluate each pair of server groups once instead of each pair of
  servers (servers that no rule, route or address range tells apart share
  one result), reuse unchanged results when a change is tried, and keep
  only rule IDs for edges that are not on a chain. Results are identical to
  before; on a 150-server synthetic account the whole set runs 8 times
  faster and uses a third of the memory. When attack chains stop at their
  limit the console now says so and offers to finish; on a large network
  the dashboard appears before the fix plan, and the plan says when it
  stopped early. `npm run synth` makes a large synthetic account and
  `npm run bench:console` times every analysis the console runs.
- Faster planning and what-if on large accounts: service reachability cuts
  ports only at the network ACLs on the path, results for interface pairs a
  change cannot affect are reused from the model it came from, and the
  planner re-analyses exposure only where a change reaches. On a synthetic
  account with every interface exposed, a fix plan takes about a quarter less
  time than before, even with the new checks.
- The fix plan considers fixes for several open risks at once, including the
  entry point of an attack chain, so one change can cut every chain from that
  server. It re-measures candidates lazily (accelerated greedy) and drops
  steps a later step made redundant. Plans report how they were found.
- The demo includes two linked accounts.
- The build fails on unused code (`noUnusedLocals`, `noUnusedParameters`),
  and tests are type-checked (`npm run typecheck:tests`, part of `npm run
  check`).

### Fixed
- Changes proposed in the console's simulator were not validated, so a port
  that was not a number gave a rule that silently matched nothing. Every
  change is now checked wherever it comes from (file, console, or the
  engine's own search).
- A CIDR with two slashes (`10.0.0.0/8/1`) is refused instead of being read
  as its first part.
- IPv6 addresses written with an IPv4 tail (`::ffff:192.0.2.1`) are read.
- `pinhole exposure`, `validate` and `blast` read only their first file;
  they now read every file given.
- The help text listed `egress`'s options under `savings`.
- The attack graph fits on screen when it opens. A tall graph is laid out in
  side-by-side columns, each with its own Internet node, instead of shrinking
  to an unreadable strip.
- The accounts and Regions grid on the dashboard keeps Region names readable
  with many Regions, scrolling sideways instead of overlapping.
- The demo's public addresses are now in the documentation range
  192.0.2.0/24 rather than addresses that look like real EC2 ones.
- The attack chain detail page lost its two-column layout after the dashboard
  layout change.

### Security
- Bidirectional override characters in names (the "Trojan Source" trick)
  are neutralised like control characters, and refused in IDs.
- Secrets are removed from every input before anything else: VPN tunnel
  configuration and pre-shared keys, and anything that looks like an AWS
  secret key or session token. Only the cleaned snapshot is kept in the
  browser.
- Tests for hostile input: randomly damaged snapshots run through every
  analysis, keys such as `__proto__`, and AWS CLI commands built from
  hostile rule descriptions run through bash to show nothing executes.

## [0.2.0] - 2026-11-13

### Added
- Service reachability between any two interfaces (`pinhole can`, console
  Reachability query), decided exactly over every protocol and port.
- Blast radius: from each internet-facing resource, the resources an attacker
  reaches by moving through remote administration and control-plane services,
  ranked as attack chains (`pinhole blast`, console Blast radius page with a
  traced chain).
- Chokepoints: the single security group rules whose removal cuts the most
  chains, proved by re-running both analyses.
- Fix finder: candidate fixes for each finding (cut ports out of a wider rule,
  remove a rule, network ACL deny, remove the public IP), each verified by
  re-analysis, with bonus and collateral paths and AWS CLI commands
  (`pinhole fix`, console issue detail).
- What-if: apply changes to a copy of the model and diff exposure and attack
  chains (`pinhole whatif`, console Simulator).
- Rule hygiene: redundant, shadowed, stale, unused and overly broad rules
  (`pinhole hygiene`, console Rule hygiene page).
- Command palette in the console (Ctrl+K or /).
- Report page: a summary, the fix plan with commands, every exposure and
  chain, rule hygiene, and method and limits, ready to print or save as PDF,
  or download as one HTML file with no script.
- Fixture 09 (lateral movement) with expected chains, hygiene, fixes and
  what-if results.

- Fix plan on the dashboard and `pinhole fix --plan`: the fewest verified
  changes that close every critical and high exposure and attack chain, each
  showing what it closes, what else it affects and its AWS CLI command.
- Fixes that restrict a rule to the VPC, keeping internal access.

- Release workflow: pushing a version tag tests, builds and publishes a
  GitHub release with the console as one HTML file, the CloudShell script,
  the IAM policy and SHA-256 checksums, with notes from this changelog. The
  tag must match the package versions.
- Contributor guide, code of conduct, issue forms (wrong result, feature)
  that remind reporters never to attach a real snapshot, and a pull request
  checklist.
- `npm run check` runs everything CI runs.

- `pinhole diff OLD NEW`: what changed between two snapshots of one account
  and region. New, wider, narrower and closed internet exposure; new and
  closed attack chains; and the security group rule, network ACL, route,
  public IP, load balancer and listener changes behind them. Text, JSON or
  Markdown, and `--fail-on LEVEL` for pipelines.
- Compare page in the console for the same comparison. Older snapshots of an
  account and region are kept for it; every other page uses only the latest,
  so loading last week's file next to today's no longer doubles findings.
- `pinhole exposure --format sarif`: SARIF 2.1.0 for GitHub code scanning,
  with a rule per kind of service, security severities and a stable
  fingerprint per exposed service.
- `pinhole exposure --format markdown` for tickets and pull request comments.

- `pinhole plan SNAPSHOT PLAN.json`: what a Terraform plan would do to
  internet exposure and attack chains before it is applied, from
  `terraform show -json` output. Security groups and their rules, network
  ACLs, routes, security group attachments and Elastic IP associations are
  placed on the snapshot; anything that cannot be placed exactly is listed as
  not analysed, with the reason. Text, JSON or Markdown, and `--fail-on`.
  Security groups the plan creates are followed through the plan's
  references, including module outputs, so a new group, its rules and its
  attachment to an existing server are checked together.
- GitHub Action (`uses: w3bcooki3/pinhole@v0.2.0`) to run the exposure, diff
  or plan check in another repository's workflow, with a job summary,
  optional SARIF, and a failing step on new exposure. CI tests it end to end.
- Simulator and change lists can attach security groups, add routes and add
  public IPs, and rules can reference prefix lists.

- `pinhole collect --region a,b,c --out-dir DIR` collects several regions in
  one run, one file each; a region that fails does not stop the others.

- IPv6 internet exposure of network interfaces, for TCP and UDP: exact over
  ports and 128-bit source ranges, through the internet gateway route, IPv6
  network ACL rules in both directions and IPv6 security group rules. IPv6
  addresses need no public IP, so dual-stack subnets are no longer a blind
  spot. Findings are marked IPv6 in every output; fixes, plans, diffs and the
  console handle them. Fixture 10 covers it.

### Changed
- One vocabulary across the console: Exposures (what the internet reaches),
  Attack chains (what a compromised server reaches next) and Rule hygiene.
  Labels and help text rewritten in plain language.
- Attack chains are merged per target; a chain is not reported when the
  internet already reaches its target directly. The demo goes from 59 chains
  to 7.
- A fix that keeps access from inside the VPC is ranked below removing the
  rule when another internet-facing server could still reach the resource,
  and says so.
- The simulator lists chains revealed by a change (hidden before because the
  internet reached the target directly) as still reachable from inside, not
  as new.
- Rule hygiene leaves out rules already reported as exposures, behind a toggle.
- Reachability query answers with a plain yes or no first.
- Exposure and attack chain details are full pages instead of narrow side
  panels: a one-sentence verdict, the evidence, verified fixes, and previous
  and next. On one column the verdict and fix come first.
- The attack graph keeps the selected path in view and shows it in a bar
  below the graph.
- Type and spacing scale with the screen, from 16px on a laptop to 20px on a
  2560px display, and follow browser zoom.
- Every detail page says when the snapshot was collected, what was and was not
  checked, and links to coverage notes. Snapshots older than a week are
  flagged.
- A chain cut on an internal hop is no longer marked recommended: it may be
  traffic the servers need, and the page says so and points to the entry
  points instead.
- Clickable rows work from the keyboard.
- Exposure findings for the same resource, protocol, ports and return path
  are merged, with the union of their sources, instead of one per deciding rule.
- The demo environment has a fifth snapshot built from fixture 09.

- README opens with the console link, a screenshot, three questions Pinhole
  answers and a quick start.
- Line endings are fixed to LF for every checkout, including on Windows.
- CI cancels superseded runs on the same branch.
- Exposure analysis is about 3 to 7 times faster on large accounts:
  interfaces that share a subnet, security groups and interface type are
  analysed once and checked per interface, and address-set comparisons no
  longer build CIDR strings. Added `npm run bench`.
- Renamed the project from CloudPath to Pinhole (the name is a registered
  trademark of another network software vendor). The CLI command is now
  `pinhole`, packages are `@pinhole/engine` and `@pinhole/collector`, and
  snapshots are written as `pinhole-snapshot-<account>-<region>.json`.
- New web console, replacing the first static page: still one offline HTML
  file with no server or network access, light by default with a dark theme,
  Inter and Geist Mono fonts (SIL OFL 1.1) embedded, a labelled demo
  environment built from the fixtures, and a six-step Connect page with the
  script and IAM policy viewer and troubleshooting notes. The design
  prototypes and their React and Cloudscape development dependencies were
  removed.

### Security
- Snapshots are validated field by field before analysis (types, ranges, ID
  and ARN shapes, account, region and time formats, sizes); failures name the
  field. Control characters are refused in structural fields and replaced in
  free text; reserved keys are refused; keyed lookups use own properties only.
- Generated AWS CLI commands pass structured parameters as JSON, so a hostile
  rule description cannot change what a fix command sets. Numbers are checked,
  comment lines are kept to one line, and hygiene commands are shell-quoted.
- `pinhole whatif --changes` validates the change list before use.
- Collector error messages are kept to one line with control characters
  removed.
- CSV export also guards cells starting with tab or carriage return; the web
  console reads at most 200 files at once.
- Web console: the Content Security Policy now allows only the page's own
  script by SHA-256 hash (no `'unsafe-inline'` for scripts), blocks all
  connections, and sends no referrer. Documentation links are shown only for
  `https://docs.aws.amazon.com/` URLs. Files over 200 MB are refused.
- CloudShell script: snapshots are written with mode 0600, and the region
  argument must look like a region name.
- CLI: control characters from snapshot text are replaced in text output, so
  tags cannot inject terminal escape sequences.
- `.gitignore` now matches `pinhole-snapshot-*.json` (it previously only
  matched names starting with `snapshot`).
- CI: GitHub Actions pinned to commit SHAs, checkout without persisted
  credentials, `npm audit` on runtime dependencies, `pages: write` limited to
  the deploy job, and Dependabot for npm and Actions. Added SECURITY.md.

### Fixed
- Snapshots of VPCs with IPv6 were refused: the IPv6 network ACL `*` rule is
  number 32768, one above the IPv4 one.
- A what-if or diff no longer reports an attack chain as closed when its
  target became directly reachable from the internet; that is shown as new
  exposure instead.
- CI now runs on Node 22 and 24 (Node 20 is end of life and the test runner
  needs Node 21 or later). Node.js 22 is the minimum supported version.
  GitHub Actions updated to current major versions, still pinned by SHA.
- Transit gateway route search is not paginated by AWS. A route table with
  more than 1000 routes is now left out with a collection error, so paths
  through it are `unknown`, instead of being analysed from a partial list.
- Classic Load Balancers were silently skipped. They are now reported as a
  coverage warning (`classic-load-balancer`).

## [0.1.0] - M1: engine and internet exposure

### Added
- Snapshot format (schema version 1) that keeps AWS API field names, so the
  SDK collector, the CloudShell script and later the Terraform adapter emit
  the same file.
- `@pinhole/engine`, with no I/O and no dependencies:
  - security group evaluation: OR'ed allow rules, CIDR / prefix list / group
    references, reference scope across peering, inter-Region peering and
    transit gateways;
  - NACL evaluation: first match by rule number, the `*` rule, and port-range
    evaluation for ephemeral return traffic;
  - routing: longest prefix, static > prefix list > propagated, blackholes,
    VPC peering (non-transitive), transit gateway route tables, AZ coverage,
    and attachment-subnet NACL rules;
  - `evaluatePath()` with forward and return checks and a three-valued
    verdict;
  - `analyzeExposure()`: exact internet exposure per interface and per load
    balancer listener, with per-target reachability and NLB client IP
    preservation;
  - port risk ranking;
  - warnings for Network Firewall, Gateway Load Balancer, appliance routes,
    ingress routing, VPN, IPv6, Global Accelerator, CloudFront, and data
    missing from the snapshot.
- `@pinhole/collector`: read-only AWS SDK v3 collector with an operation
  allow-list; failed calls are recorded in the snapshot.
- `scripts/cloudshell-collect.sh`: collector that needs only the AWS CLI and jq.
- `docs/iam-policy.json`: the 26 read-only actions the collector uses.
- `pinhole` CLI: `collect`, `exposure` (text or JSON, `--min-severity`,
  `--fail-on`), `validate`.
- Eight fixtures with expected answers and AWS documentation links; unit and
  scenario tests; CI on Node 20 and 22; README pass count checked in CI.
- `docs/model.md`: every modelled behaviour with its documentation source.
- Static web page (`packages/web`, built to `site/index.html` with
  `npm run build:web`): drop a snapshot and get the exposure report, all in
  the browser, with no network access (enforced by Content Security Policy).
  Brought forward from M4 so the tool can be used without installing Node.
- GitHub Pages workflow that tests, builds and publishes the page.
- Web console:
  - Navigation between Overview (KPIs, highest risks, severity, exposed
    services), Exposure findings (sortable, filterable table with a detail
    panel: path trace with rule IDs, targets, what to change, every check with
    AWS doc links), Attack surface map (internet, way in, resources and
    targets, grouped by VPC), Coverage, and Connect an AWS account.
  - Connect an AWS account: six guided CloudShell steps, with copy-ready
    commands that follow the chosen regions, a paste-in command that writes
    the script, download and clean-up instructions, permissions, and
    troubleshooting.
  - Several snapshots (accounts and regions) loaded side by side; JSON and
    CSV export (CSV cells are protected against formula injection); light and
    dark themes; phone layout. IBM Plex is embedded (SIL OFL 1.1).
- The collector script now prints the full path of the snapshot and the next
  step when it finishes.

[Unreleased]: https://github.com/w3bcooki3/pinhole/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/w3bcooki3/pinhole/releases/tag/v0.2.0
