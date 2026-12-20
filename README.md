# network-feeds

Builds the IP and domain blocklist that gateways pull as a network feed.

**Three published files, by how a gateway uses them**

| File | Contents | For |
|---|---|---|
| `global.txt` | addresses and ranges only (IPv4 and IPv6). No names | a network feed object used in access rules |
| `named-checkpoint.csv` | every name, plus the entries of each `### CVE-... ###` block in `manual_iocs.txt`, each named after its CVE. Check Point IoC format | an IoC feed object on a gateway that already uses `global.txt` |
| `global-checkpoint.csv` | everything except IPv6, in Check Point IoC format | an IoC feed object on a gateway that cannot use a network feed |

Names are not in `global.txt` because a gateway resolves a name in a network feed to addresses and
then matches traffic by address. A bad name parked on a shared front end (a large CDN) then blocks
every other service behind that address. In an IoC feed the Threat Prevention blades match the
name itself.

| Branch | Holds | Changed by |
|---|---|---|
| `main` | `scripts/update_iocs.py`, `sources.yml`, `never_block.txt`, `manual_iocs.txt`, the workflow | pull request with one approval |
| `feed` | the generated `global.txt`, `global-checkpoint.csv` and their build record `stats.json`, plus `snort-staging.rules` and `snort-customers.rules` (copies of the two files in `snort/`) | the workflow only |

Gateways fetch `https://raw.githubusercontent.com/S5-Technology-Group/network-feeds/feed/global.txt`.

Quantum Spark and locally managed SMB appliances cannot use a Network Feed object. They take the
same entries as a Threat Prevention IoC feed in Check Point format (sk132193):
`https://raw.githubusercontent.com/S5-Technology-Group/network-feeds/feed/global-checkpoint.csv`.
It holds every IPv4 address (TYPE `IP`), every IPv4 range written first-last (TYPE `IP Range`)
and every domain (TYPE `Domain`), all with PRODUCT `AB`. IPv6 entries are left out of this file.

## Snort rules

Interim Snort rules for S5's own gateways are kept in `snort/staging.rules`; `snort/customers.rules`
is reserved and must hold no rules for now. Both are changed only by pull request, and the build
copies them unchanged to the `feed` branch as `snort-staging.rules` and `snort-customers.rules`
(`https://raw.githubusercontent.com/S5-Technology-Group/network-feeds/feed/snort-staging.rules`).

`python3 -I scripts/check_snort.py` checks both files: every rule must pass the rule checker for the
CVE named in its own `msg` (`S5 interim CVE-YYYY-NNNNN <name>`), a sid may appear once across both
files, and a CVE may have one rule per file. `snort/staging.rules` must always hold the harmless standing
rule `CVE-0000-00002`: a gateway does not apply a file with no rules, so without it the last rule removed
would stay active. The pull request check runs it, and so does the publish
step, so a rules file that fails is never published (the indicator files still publish, and the run shows as failed). A rule derived from an Emerging Threats Open rule must
carry the Emerging Threats copyright notice in a comment line above it.

`scripts/snort_check.py` is a byte-identical copy of `services/ioc-feed/ioc_feed/snort_check.py` in
the platform repository. The original lives there; the two files must
match, so change the original and copy it here, never edit this copy alone.

## How a build works

The workflow "Update IOC Feeds" runs every six hours (GitHub may delay it), and at once when a
change to the lists or the script is merged to `main`. It fetches every source in `sources.yml`,
adds `manual_iocs.txt`, applies the guards and commits `global.txt` and `stats.json` to `feed`.

A build publishes NOTHING, and shows as failed, when:

- a source cannot be fetched or comes back with no valid entry;
- the Microsoft 365 or GitHub address list (part of the never-block list) cannot be read;
- the total fell below 80% or rose above 300% of the last published file. If the change is
  expected, run the workflow by hand with "accept_count_change" ticked.

The last good file stays in place until a build succeeds.

Entries are refused, and counted per source in `stats.json`, when they are:

- private or reserved address space (manual entries are exempt from this one);
- on the never-block list: `never_block.txt` plus the ranges Microsoft 365 and GitHub publish;
- wider than the limit: /16 (IPv4) and /32 (IPv6) for a source unless `sources.yml` says
  otherwise, /24 and /48 for a hand-added entry.

## Adding an entry by hand

Edit `manual_iocs.txt` in a pull request: one address, range or domain per line, `#` starts a
comment. The pull request check fails if an entry is on the never-block list or too wide. Lines
that are neither an address nor a domain (for example `*.example.com`) are not published; the
check lists them.

## Testing a change to the script

Push a branch and run the workflow from it: `gh workflow run "Update IOC Feeds" --ref <branch>`.
A run from any branch other than `main` publishes to `scratch/<branch>`, never to `feed`.

## Secrets

`ABUSECH_AUTH_KEY`: a free abuse.ch Auth-Key (https://auth.abuse.ch/), used for the ThreatFox and
URLhaus APIs.
