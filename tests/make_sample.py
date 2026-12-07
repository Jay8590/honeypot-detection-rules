"""Generate tests/sample_cowrie.json: synthetic Cowrie events that mirror the patterns
seen on the Honeypot Diaries sensor. Each scenario is built to fire (or not fire) a
specific rule, so the test run proves both detection and the absence of false hits.

Usage: python tests/make_sample.py
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

SENSOR = "honeypot-mum-01"
DST_IP = "10.0.0.10"  # private address on purpose: never commit the real sensor IP
START = datetime(2026, 12, 3, 14, 0, 0, tzinfo=timezone.utc)
events = []
_sess = 0


def ts(offset_s):
    return (START + timedelta(seconds=offset_s)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def new_session(src_ip, t):
    global _sess
    _sess += 1
    sid = f"{_sess:012x}"
    events.append({"eventid": "cowrie.session.connect", "src_ip": src_ip, "src_port": 40000 + _sess,
                   "dst_ip": DST_IP, "dst_port": 22, "session": sid, "protocol": "ssh",
                   "timestamp": ts(t), "sensor": SENSOR})
    return sid


def login(src_ip, sid, user, pw, t, ok=False):
    events.append({"eventid": "cowrie.login.success" if ok else "cowrie.login.failed",
                   "username": user, "password": pw, "src_ip": src_ip, "session": sid,
                   "timestamp": ts(t), "sensor": SENSOR})


def cmd(src_ip, sid, text, t):
    events.append({"eventid": "cowrie.command.input", "input": text, "src_ip": src_ip,
                   "session": sid, "timestamp": ts(t), "sensor": SENSOR})


# 1. Login flood: 40 attempts in ~3 minutes from the top IP -> fires login flood
flood_ip = "109.160.32.129"
pwds = ["123456", "password", "admin", "12345", "qwerty", "1234", "111111", "root123"]
for i in range(40):
    sid = new_session(flood_ip, i * 4)
    login(flood_ip, sid, "root", pwds[i % len(pwds)], i * 4 + 1)

# 2. Username spray: 8 different usernames in 2 minutes -> fires username spray
spray_ip = "203.0.113.50"
for i, user in enumerate(["root", "admin", "support", "ubuntu", "oracle", "test", "git", "postgres"]):
    sid = new_session(spray_ip, 600 + i * 15)
    login(spray_ip, sid, user, "123456", 601 + i * 15)

# 3. Bot session: default creds, instant uname, miner check, Telegram tdata look
bot_ip = "198.51.100.23"
sid = new_session(bot_ip, 1200)
login(bot_ip, sid, "root", "123456", 1201, ok=True)
cmd(bot_ip, sid, "uname -s -v -n -r -m", 1203)
cmd(bot_ip, sid, "ps -ef | grep '[Mm]iner'", 1205)
cmd(bot_ip, sid, "ls -la ~/.local/share/TelegramDesktop/tdata /home/*/.local/share/TelegramDesktop/tdata "
    "/dev/ttyGSM* /dev/ttyUSB-mod* /var/spool/sms/* /var/log/smsd.log /etc/smsd.conf* /usr/bin/qmuxd "
    "/var/qmux_connect_socket /etc/config/simman /dev/modem* /var/config/sms/*", 1207)

# 4. Second bot: support/support then uname -a -> default creds + uname-after-login
bot2_ip = "198.51.100.77"
sid = new_session(bot2_ip, 1800)
login(bot2_ip, sid, "support", "support", 1801, ok=True)
cmd(bot2_ip, sid, "uname -a", 1802)

# 5. Negative: "slow human" logs in, runs uname 10 minutes later (outside the 1m window),
#    and greps for a container (must NOT trip the miner rule)
slow_ip = "192.0.2.44"
sid = new_session(slow_ip, 2400)
login(slow_ip, sid, "deploy", "S3cure!Pass", 2401, ok=True)
cmd(slow_ip, sid, "docker ps | grep container", 2500)
cmd(slow_ip, sid, "uname -r", 3001)

# 6. Negative: a single stray attempt (no flood, no spray, not a default pair)
sid = new_session("192.0.2.99", 3600)
login("192.0.2.99", sid, "jay", "hunter2", 3601)

# 7. Third bot: path-obfuscated uname, Telegram key search, RouterOS check, shell probe
bot3_ip = "198.51.100.150"
sid = new_session(bot3_ip, 4200)
login(bot3_ip, sid, "root", "password", 4201, ok=True)
cmd(bot3_ip, sid, "/bin/./uname -s -v -n -r -m", 4202)
cmd(bot3_ip, sid, "locate D877F783D5D3EF8Cs", 4204)
cmd(bot3_ip, sid, "/ip cloud print", 4206)
cmd(bot3_ip, sid, "sh -c 'set -- '\"'\"'check_0123456789abcdef0123456789abcdef_arg1'\"'\"' "
    "'\"'\"'check_0123456789abcdef0123456789abcdef_arg2'\"'\"'; printf '\"'\"'\\n%s|%s\\n'\"'\"' "
    "'\"'\"'check_0123456789abcdef0123456789abcdef_small_positional'\"'\"' \"$#|$1|$2\"'", 4208)

# 8. Proxy abuser: tunnels traffic through the server, then drops a fake "sshd" over SFTP
proxy_ip = "203.0.113.200"
sid = new_session(proxy_ip, 4800)
login(proxy_ip, sid, "deploy", "deploy2024", 4801, ok=True)
events.append({"eventid": "cowrie.direct-tcpip.request", "src_ip": proxy_ip, "session": sid,
               "dst_ip": "1.1.1.1", "dst_port": 53, "timestamp": ts(4803), "sensor": SENSOR})
events.append({"eventid": "cowrie.session.file_upload", "src_ip": proxy_ip, "session": sid,
               "filename": "sshd", "shasum": "0" * 64, "timestamp": ts(4810), "sensor": SENSOR})

# 9. Probe-suite variant without the positional test (only transport_done marker)
sid = new_session("198.51.100.201", 5400)
login("198.51.100.201", sid, "root", "Pa55w0rd!", 5401, ok=True)
cmd("198.51.100.201", sid, "echo; echo 'check_fedcba9876543210fedcba9876543210_transport_done'", 5402)

events.sort(key=lambda e: e["timestamp"])
out = Path(__file__).with_name("sample_cowrie.json")
out.write_text("\n".join(json.dumps(e) for e in events) + "\n")
print(f"wrote {len(events)} events to {out}")
