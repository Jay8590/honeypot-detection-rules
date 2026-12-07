# Honeypot Detection Rules

Sigma detection rules written from real attacker behaviour captured on my Cowrie SSH honeypot (Honeypot Diaries series). Every rule is tested against both synthetic data and my own honeypot logs, with no SIEM required.

## Where the data came from

A Cowrie SSH honeypot on an Oracle Cloud free-tier VM (Mumbai region). In the first 22 hours:

- 1,852 login attempts from 89 connecting IPs (31 actually tried credentials)
- One IP made 1,286 of those attempts
- Top credentials: `root/123456`, `support/support`, `root/password`
- After getting a shell, bots ran `uname` recon (~1,480 times, some as `/bin/./uname` to dodge simple matching), checked for competing crypto miners, went looking for Telegram Desktop session files, probed for routers and SMS modems, and tested whether the shell was real

Note: Cowrie accepts most passwords by design, so a "successful login" on a honeypot is a bot reaching a fake shell, not a breach.

## Rules

| Rule | Type | Catches | ATT&CK | Level |
| --- | --- | --- | --- | --- |
| [SSH Login Flood From Single Source](rules/cowrie/cowrie_ssh_login_flood.yml) | Correlation: event count | 20+ login attempts from one IP in 5 minutes | T1110.001 | high |
| [SSH Username Spraying From Single Source](rules/cowrie/cowrie_ssh_username_spray.yml) | Correlation: value count | 5+ distinct usernames from one IP in 10 minutes | T1110.003 | medium |
| [SSH Login Attempt With Common Default Credentials](rules/cowrie/cowrie_ssh_default_credentials.yml) | Single event | Default pairs like root/123456, support/support | T1078.001, T1110.001 | medium |
| [Uname System Discovery Command](rules/cowrie/cowrie_uname_recon_command.yml) | Single event | Any `uname` in a shell session | T1082 | low |
| [Uname Recon Immediately After SSH Login](rules/cowrie/cowrie_uname_recon_after_login.yml) | Correlation: temporal ordered | Login, then `uname` within 1 minute, same session | T1082, T1078 | high |
| [Process Search For Competing Crypto Miners](rules/cowrie/cowrie_competing_miner_check.yml) | Single event | `ps`/`pkill`/`/proc` combined with miner names | T1057 | high |
| [Telegram Desktop Session Data Access](rules/cowrie/cowrie_telegram_tdata_access.yml) | Single event | Commands touching `TelegramDesktop/tdata` or searching for its `D877F783D5D3EF8C` key folder | T1083, T1005 | high |
| [Shell Positional Parameter Probe](rules/cowrie/cowrie_shell_emulation_probe.yml) | Single event | Scripted `set --` test that checks whether the shell is real or emulated | T1497 | medium |
| [Router And SMS Modem Device Discovery](rules/cowrie/cowrie_router_modem_discovery.yml) | Single event | MikroTik `/ip` commands and searches for GSM modems / SMS gateways | T1082, T1120 | medium |

The correlation rules use the Sigma v2 correlation format. Each correlation file contains its own base rule(s) so every file converts on its own.

### Why two uname rules?

`uname` alone is low signal: admins run it too. `uname` within a minute of login, in the same session, is a script. The low rule is for hunting; the high rule is for alerting.

## Log source

The rules use a custom log source, `product: cowrie, service: ssh`, with Cowrie's native JSON field names (`eventid`, `src_ip`, `session`, `username`, `password`, `input`, `timestamp`). No field mapping is needed for raw `cowrie.json`. To use these on Linux `sshd` or auditd logs in a real SIEM, map the fields in a processing pipeline.

## Testing

`tests/run_tests.py` compiles each rule to SQL with the official [pySigma SQLite backend](https://github.com/SigmaHQ/pySigma-backend-sqlite) (correlations included), loads a Cowrie log into an in-memory SQLite table, and runs every query.

Requires Python 3.11 or newer.

```bash
pip install -r requirements.txt

# 1. Synthetic data: checks each rule fires on the right IPs/sessions and nowhere else
python tests/run_tests.py

# 2. Real honeypot log: prints what each rule caught
python tests/run_tests.py path/to/cowrie.json

# Lint the rules
sigma check -c validation.yml rules/
```

The synthetic set (`tests/make_sample.py`) includes negative cases on purpose: a slow human who runs `uname` ten minutes after logging in, a `docker ps | grep container` that must not trip the miner rule, and a single stray login that must not count as a flood.

## Converting for a SIEM

```bash
sigma plugin install splunk
sigma convert -t splunk --without-pipeline rules/cowrie/cowrie_ssh_default_credentials.yml
```

Swap in the backend for your platform (`sigma list targets`). `--without-pipeline` works because the field names already match Cowrie's JSON.

## Tuning notes

Thresholds (20 attempts / 5 min, 5 usernames / 10 min) are starting points for an internet-facing honeypot. On a production server, lower the flood threshold and raise the spray threshold to suit normal user behaviour.

## Licence

MIT
