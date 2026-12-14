# network-feeds

Builds the IP and domain blocklist that gateways pull as a network feed.

| Branch | Holds | Changed by |
|---|---|---|
| `main` | `scripts/update_iocs.py`, `sources.yml`, `never_block.txt`, `manual_iocs.txt`, the workflow | pull request with one approval |
| `feed` | the generated `global.txt` and its build record `stats.json` | the workflow only |

Gateways fetch `https://raw.githubusercontent.com/S5-Technology-Group/network-feeds/feed/global.txt`.

Quantum Spark and locally managed SMB appliances cannot use a Network Feed object. They take the
same entries as a Threat Prevention IoC feed in Check Point format (sk132193):
`https://raw.githubusercontent.com/S5-Technology-Group/network-feeds/feed/global-checkpoint.csv`.
It holds every IPv4 address (TYPE `IP`), every IPv4 range written first-last (TYPE `IP Range`)
and every domain (TYPE `Domain`), all with PRODUCT `AB`. IPv6 entries are left out of this file.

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
