#!/usr/bin/env bash
# Ghost Single User Proxy v3.5.2
# Debian/Ubuntu LXC; one already-configured IPv4; no network changes.
# HAProxy single TCP port 8000 -> Squid HTTP/HTTPS CONNECT or Ghost SOCKS5.
# Public access from any client IPv4; mandatory shared authentication.
# Backend listeners are loopback-only; per-source connection rate limits.
set -Eeuo pipefail
umask 077

SQUID_CONF='/etc/squid/squid.conf'
DANTE_CONF='/etc/danted.conf' # legacy install detection only
SOCKS_PROGRAM='/usr/local/libexec/ghost-socks5.py'
SOCKS_UNIT='/etc/systemd/system/ghost-socks5.service'
HAPROXY_CONF='/etc/haproxy/haproxy.cfg'
PROXY_PORT=8000
HTTP_BACKEND_PORT=18080
SOCKS_BACKEND_PORT=11080
PASSFILE='/etc/squid/ghost-proxy.passwd'
AUTH_HELPER='/usr/local/libexec/ghost-proxy-auth'
PAM_CONF='/etc/pam.d/ghost-proxy'
EXPORT='/root/ghost-proxy-list.txt'
NCSA='/usr/lib/squid/basic_ncsa_auth'
POLICY='/usr/sbin/policy-rc.d'
PASSWORD_TOOL='/usr/local/sbin/ghost-proxy-password'

err() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
say() { printf '\n\033[1;36m%s\033[0m\n' "$*"; }
[[ $EUID -eq 0 ]] || err 'Run as root.'
[[ -r /etc/os-release ]] || err 'Unsupported OS.'
source /etc/os-release
case "${ID:-}" in debian|ubuntu) ;; *) err 'Use Debian or Ubuntu.';; esac
[[ -d /run/systemd/system ]] || err 'A systemd-based LXC is required.'

# Match only Ghost installations; do not overwrite arbitrary live proxies.
managed_install() {
    [[ -f "$PASSFILE" && -f "$SOCKS_PROGRAM" && -f "$SOCKS_UNIT" && -f "$EXPORT" ]] &&
    grep -Fxq '# GHOST SINGLE USER PROXY v3.5' "$SQUID_CONF" &&
    grep -Fxq '# GHOST SINGLE-PORT PROXY v3.5' "$HAPROXY_CONF" &&
    grep -Fxq '# GHOST SOCKS5 BACKEND v3.5' "$SOCKS_PROGRAM" &&
    grep -Fxq '# GHOST SOCKS5 SERVICE v3.5' "$SOCKS_UNIT"
}

legacy_managed_install() {
    [[ -f "$PASSFILE" && -f "$AUTH_HELPER" && -f "$PAM_CONF" && -f "$EXPORT" ]] &&
    grep -Eq '^# GHOST SINGLE USER PROXY v3\.[1234]$' "$SQUID_CONF" &&
    grep -Eq '^# GHOST SINGLE USER PROXY v3\.[1234]$' "$DANTE_CONF" &&
    grep -Eq '^# GHOST SINGLE-PORT PROXY v3\.[1234]$' "$HAPROXY_CONF"
}

# Prior versions restore original package configurations and stop/disable
# services after a failed installation. Reuse only inactive default packages,
# never overwrite an existing customized Squid/HAProxy service.
package_installed() {
    dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'
}

stock_config() {
    local package="$1" path="$2" expected actual
    [[ -f "$path" && ! -L "$path" ]] || return 1
    expected=$(dpkg-query -W -f='${Conffiles}' "$package" 2>/dev/null |
        awk -v p="$path" '$1==p {print $2; exit}')
    [[ "$expected" =~ ^[0-9a-f]{32}$ ]] || return 1
    actual=$(md5sum -- "$path" | awk '{print $1}')
    [[ "$actual" == "$expected" ]]
}

inactive_disabled() {
    local service="$1" state enabled
    state=$(systemctl show -p ActiveState --value "$service" 2>/dev/null || true)
    enabled=$(systemctl is-enabled "$service" 2>/dev/null || true)
    [[ "$state" == inactive || "$state" == failed ]] &&
    [[ "$enabled" == disabled || "$enabled" == static || "$enabled" == indirect ]]
}

# Ubuntu only: relax the standard local-login password policy, not proxy auth.
# No account password is set or tested here. Preserve the original PAM file.
configure_ubuntu_password_policy() {
    [[ "${ID:-}" == ubuntu ]] || return 0
    local common="${1:-/etc/pam.d/common-password}"
    say 'Configuring Ubuntu to allow simple local-account passwords'
    python3 - "$common" <<'UBUNTUPAM'
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

path = Path(sys.argv[1])
backup = path.with_name(path.name + ".ghost-original")
st = path.lstat()
if not stat.S_ISREG(st.st_mode):
    sys.exit("Refusing to modify a non-regular PAM configuration.")
original = path.read_text()
lines = original.splitlines(keepends=True)
module_re = re.compile(
    r"^\s*-?password\s+(\[[^\]]+\]|\S+)\s+(?:\S*/)?(pam_[\w]+\.so)(?=\s|$)"
)
quality = {"pam_pwquality.so", "pam_cracklib.so", "pam_passwdqc.so"}
standard = quality | {"pam_unix.so", "pam_deny.so", "pam_permit.so"}
entries = []
for index, line in enumerate(lines):
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        continue
    match = module_re.match(line)
    if not match or match.group(2) not in standard:
        sys.exit("Custom PAM password stack detected; no password policy changes were made.")
    entries.append((index, match.group(1), match.group(2)))
unix = [index for index, _, name in entries if name == "pam_unix.so"]
rules = [(index, control) for index, control, name in entries if name in quality]
if len(unix) != 1 or any(index > unix[0] or control not in {"required", "requisite"}
                         for index, control in rules):
    sys.exit("Unsupported PAM password module ordering; no policy changes were made.")
# Only modify the normal local password stack. A numeric jump over a
# non-standard quality rule could otherwise change the PAM control flow.
if [(control, name) for _, control, name in entries if name not in quality] != [
        ("[success=1 default=ignore]", "pam_unix.so"),
        ("requisite", "pam_deny.so"),
        ("required", "pam_permit.so")]:
    sys.exit("Non-standard PAM password control flow; no policy changes were made.")
for index, _ in rules:
    lines[index] = "# Ghost installer disabled password complexity: " + lines[index].lstrip()
index = unix[0]
line = lines[index]
end = module_re.match(line).end()
prefix, suffix = line[:end], line[end:]
# Once the standalone quality module is disabled, pam_unix must prompt
# for its own password instead of requiring an earlier module's token.
# minlen=1 allows short, non-empty passwords. Keep the hashing options.
args, sep, comment = suffix.partition("#")
options = [x for x in args.split()
           if x not in {"obscure", "use_authtok"} and not x.startswith("minlen=")]
lines[index] = prefix + " " + " ".join(["minlen=1"] + options)
if sep:
    lines[index] += " #" + comment.rstrip("\n")
if line.endswith("\n"):
    lines[index] += "\n"
updated = "".join(lines)
if updated == original:
    print("Ubuntu password complexity policy already configured.")
    sys.exit(0)

# Save only the first original and replace the live file atomically.
if backup.exists() or backup.is_symlink():
    if not stat.S_ISREG(backup.lstat().st_mode):
        sys.exit("Unsafe existing password policy backup.")
else:
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(original)
        f.flush()
        os.fsync(f.fileno())
fd, temp = tempfile.mkstemp(prefix=".ghost-common-password-", dir=path.parent)
try:
    with os.fdopen(fd, "w") as f:
        os.fchown(f.fileno(), st.st_uid, st.st_gid)
        os.fchmod(f.fileno(), stat.S_IMODE(st.st_mode))
        f.write(updated)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp, path)
finally:
    if os.path.exists(temp):
        os.unlink(temp)
print("Ubuntu password complexity disabled; original saved at " + str(backup))
UBUNTUPAM
}

install_password_tool() {
    local temp
    install -d -m 0755 /usr/local/sbin
    if [[ -L "$PASSWORD_TOOL" ]] || { [[ -e "$PASSWORD_TOOL" ]] && ! grep -q '^# GHOST PROXY PASSWORD TOOL' "$PASSWORD_TOOL"; }; then
        err "Refusing to overwrite unrelated file: $PASSWORD_TOOL"
    fi
    temp=$(mktemp /usr/local/sbin/.ghost-password.XXXXXX)
    cat > "$temp" <<'PASSWORDTOOL'
#!/usr/bin/python3 -I
# GHOST PROXY PASSWORD TOOL v3.5.2
"""Rotate the one shared Ghost proxy credential without reinstalling."""
import argparse
import bcrypt
import fcntl
import getpass
import grp
import ipaddress
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import stat
import time
import string
import subprocess
import sys
import tempfile

PASSFILE = Path("/etc/squid/ghost-proxy.passwd")
EXPORT = Path("/root/ghost-proxy-list.txt")
LOCK = Path("/run/lock/ghost-proxy-password.lock")
HTPASSWD = "/usr/bin/htpasswd"
SYSTEMCTL = "/usr/bin/systemctl"
SERVICES = ("squid.service", "ghost-socks5.service")
os.umask(0o077)

def valid_password(value):
    return (re.fullmatch(r"[A-Za-z0-9]{8}", value) is not None
            and any(c.isalpha() for c in value)
            and any(c.isdigit() for c in value))

def generate_password(old):
    alphabet = string.ascii_letters + string.digits
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(8))
        if value != old and valid_password(value):
            return value

def regular_root_file(path, private=False):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0:
        raise RuntimeError(f"Not a managed root-owned regular file: {path}")
    if private and st.st_mode & 0o077:
        raise RuntimeError(f"Credentials file permissions are not private: {path}")

def read_credentials():
    regular_root_file(PASSFILE)
    regular_root_file(EXPORT, private=True)
    contents = EXPORT.read_bytes()
    fields = dict(line.split("=", 1) for line in contents.decode("ascii").splitlines()
                  if "=" in line)
    ip = str(ipaddress.IPv4Address(fields["IP"]))
    user, password = fields["USERNAME"], fields["PASSWORD"]
    if not re.fullmatch(r"ghost[0-9]{1,3}proxy[0-9]{1,3}", user):
        raise RuntimeError("Unexpected username in the existing Ghost installation")
    if not valid_password(password):
        raise RuntimeError("Existing password file is not a supported Ghost installation")
    original_hash = PASSFILE.read_bytes()
    records = original_hash.splitlines()
    if len(records) != 1 or not records[0].startswith(user.encode("ascii") + b":"):
        raise RuntimeError("Password database must contain exactly the existing Ghost user")
    return ip, user, password, original_hash, contents

def run(args, secret=None, timeout=60):
    result = subprocess.run(args, input=(secret + "\n").encode("ascii") if secret is not None else None,
                            stdin=subprocess.DEVNULL if secret is None else None,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False)
    return result

def db_ok(user, password):
    lines = PASSFILE.read_bytes().splitlines()
    if len(lines) != 1:
        return False
    name, _, hashed = lines[0].partition(b":")
    try:
        return name == user.encode("ascii") and bcrypt.checkpw(password.encode("ascii"), hashed)
    except ValueError:
        return False

def socks_ok(ip, user, password):
    user, password = user.encode("ascii"), password.encode("ascii")
    def recv_exact(sock, count):
        data = b""
        while len(data) < count:
            chunk = sock.recv(count - len(data))
            if not chunk:
                raise RuntimeError("SOCKS5 connection unexpectedly closed")
            data += chunk
        return data
    with socket.create_connection((ip, 8000), timeout=10) as sock:
        sock.settimeout(10)
        sock.sendall(b"\x05\x01\x02")
        if recv_exact(sock, 2) != b"\x05\x02":
            raise RuntimeError("SOCKS5 username/password method unavailable")
        sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
        result = recv_exact(sock, 2)
        if result == b"\x01\x00":
            return True
        if result == b"\x01\x01":
            return False
        raise RuntimeError("Invalid SOCKS5 authentication response")

def verify_live(ip, user, expected, rejected):
    deadline = time.monotonic() + 20
    while True:
        try:
            if not socks_ok(ip, user, expected) or socks_ok(ip, user, rejected):
                raise RuntimeError("SOCKS5 live credential check failed")
            return
        except (OSError, RuntimeError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.5)

def running():
    # is-active with multiple services can return success if only one is active.
    return all(run([SYSTEMCTL, "is-active", "--quiet", service], timeout=20).returncode == 0
               for service in (*SERVICES, "haproxy.service"))

def restart_backends():
    if run([SYSTEMCTL, "restart", *SERVICES], timeout=120).returncode != 0 or not running():
        raise RuntimeError("Proxy backends did not restart successfully")

def atomic_write(path, contents, mode, gid):
    fd, name = tempfile.mkstemp(prefix=".ghost-rotate-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            os.fchown(file.fileno(), 0, gid)
            os.fchmod(file.fileno(), mode)
            file.write(contents)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, path)
    finally:
        try:
            os.unlink(name)
        except FileNotFoundError:
            pass

def print_proxy_line(ip, user, password):
    line = f"{ip}:8000:{user}:{password}"
    # Bold green on the terminal; plain text when redirected or piped.
    if sys.stdout.isatty():
        print(f"\033[1;32m{line}\033[0m")
    else:
        print(line)

def export_bytes(ip, user, password):
    return (f"IP={ip}\nUSERNAME={user}\nPASSWORD={password}\n"
            f"HTTP={ip}:8000:{user}:{password}\n"
            f"HTTPS_CONNECT={ip}:8000:{user}:{password}\n"
            f"SOCKS5={ip}:8000:{user}:{password}\n").encode("ascii")

def on_term(_sig, _frame):
    raise InterruptedError("Password rotation interrupted")

def main():
    parser = argparse.ArgumentParser(description="Change the shared Ghost proxy password without reinstalling.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--random", action="store_true", help="Generate a new 8-character password without prompting")
    group.add_argument("--show", action="store_true", help="Show current credentials (root only)")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise RuntimeError("Run as root.")
    with LOCK.open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        ip, user, old, old_hash, old_export = read_credentials()
        if args.show:
            print(old_export.decode("ascii"), end="")
            print_proxy_line(ip, user, old)
            return
        if not running():
            raise RuntimeError("Proxy services are not all running; start them before changing credentials")
        if not db_ok(user, old):
            raise RuntimeError("Current credential export and authentication database do not match; not modifying")
        if args.random:
            new = generate_password(old)
        else:
            if not sys.stdin.isatty():
                raise RuntimeError("Run interactively, or use --random for a non-interactive password change")
            new = getpass.getpass("Enter new 8-character password (Enter = generate random): ")
            if not new:
                new = generate_password(old)
            else:
                if not valid_password(new):
                    raise RuntimeError("Use exactly 8 ASCII letters/numbers containing both letters and digits")
                if new != getpass.getpass("Repeat new password: "):
                    raise RuntimeError("Passwords do not match")
            if new == old:
                raise RuntimeError("New password must differ from the old password")
        result = run([HTPASSWD, "-n", "-B", "-C", "9", "-i", user], new, 30)
        record = result.stdout.strip()
        if result.returncode or not re.fullmatch(re.escape(user.encode("ascii")) + rb":\$2[aby]\$09\$[./A-Za-z0-9]{53}", record):
            raise RuntimeError("Could not generate the new bcrypt credential")
        new_hash = record + b"\n"
        group_id = grp.getgrnam("proxy").gr_gid
        # Roll back both files and backend connections if a normal failure occurs
        # during rotation. Existing username and listener configuration stay intact.
        changed = False
        try:
            changed = True
            atomic_write(PASSFILE, new_hash, 0o640, group_id)
            if not db_ok(user, new) or db_ok(user, old):
                raise RuntimeError("Shared credential verification failed")
            restart_backends()
            verify_live(ip, user, new, old)
            atomic_write(EXPORT, export_bytes(ip, user, new), 0o600, 0)
        except BaseException as exc:
            if changed:
                try:
                    atomic_write(PASSFILE, old_hash, 0o640, group_id)
                    atomic_write(EXPORT, old_export, 0o600, 0)
                    restart_backends()
                    verify_live(ip, user, old, new)
                except BaseException:
                    raise RuntimeError("Rotation failed AND automatic rollback was incomplete; check both proxy services immediately") from exc
            raise RuntimeError("Password change failed; the original credential was restored") from exc
        print("\nPassword successfully changed for all three protocols.")
        print(f"IP: {ip}\nPort: 8000\nUsername: {user}\nNew password: {new}")
        print(f"Credentials saved to {EXPORT}. Backend connections were restarted.")
        print_proxy_line(ip, user, new)

if __name__ == "__main__":
    signal.signal(signal.SIGTERM, on_term)
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
PASSWORDTOOL
    chmod 0750 "$temp"
    chown root:root "$temp"
    mv -f "$temp" "$PASSWORD_TOOL"
}

case "$#" in
    0) MODE=install ;;
    1)
        case "$1" in
            --change-password) MODE=change ;;
            --random-password) MODE=random ;;
            --show-password) MODE=show ;;
            --help|-h)
                printf 'Usage: bash %s [--change-password | --random-password | --show-password]\n' "$0"
                exit 0 ;;
            *) err "Unknown option: $1" ;;
        esac ;;
    *) err 'Too many arguments.' ;;
esac
if managed_install; then
    install_password_tool
    case "$MODE" in
        change) exec "$PASSWORD_TOOL" ;;
        random) exec "$PASSWORD_TOOL" --random ;;
        show) exec "$PASSWORD_TOOL" --show ;;
        install)
            configure_ubuntu_password_policy || printf 'WARNING: Custom Ubuntu login password policy left unchanged.\n' >&2
            printf '\nGhost public proxy is already installed; no reinstall or password change performed.\n'
            printf 'Password manager installed: %s\n' "$PASSWORD_TOOL"
            printf 'Change password: ghost-proxy-password\nGenerate random: ghost-proxy-password --random\nShow current: ghost-proxy-password --show\n'
            exec "$PASSWORD_TOOL" --show ;;
    esac
fi
if legacy_managed_install; then
    [[ -x "$PASSWORD_TOOL" ]] || err 'Legacy Ghost installation detected; no files were overwritten.'
    case "$MODE" in
        change) exec "$PASSWORD_TOOL" ;;
        random) exec "$PASSWORD_TOOL" --random ;;
        show) exec "$PASSWORD_TOOL" --show ;;
        install) err 'A completed legacy Ghost installation already exists. This release automatically recovers failed installations; it does not overwrite a completed legacy deployment.' ;;
    esac
fi
[[ "$MODE" == install ]] || err 'No compatible Ghost public proxy installation detected. Run the installer without options.'
export DEBIAN_FRONTEND=noninteractive
# Bootstrap prerequisites automatically on minimal Debian/Ubuntu LXC templates.
if ! command -v ip >/dev/null || ! command -v ss >/dev/null || ! command -v python3 >/dev/null; then
    apt-get update
    apt-get install -y --no-install-recommends iproute2 python3
fi

# Recover packages left installed by a failed old Ghost run, but only
# when their original package config is unchanged and services are inactive.
for pkg in squid haproxy; do
  if package_installed "$pkg"; then
    case "$pkg" in squid) conf="$SQUID_CONF";; haproxy) conf="$HAPROXY_CONF";; esac
    stock_config "$pkg" "$conf" && inactive_disabled "$pkg.service" ||
        err "$pkg has an active/enabled or customized installation; refusing to overwrite it."
    printf 'Reusing inactive package from a previous failed installation: %s\n' "$pkg"
  fi
done
if package_installed dante-server; then
    inactive_disabled danted.service ||
        err 'An active/enabled Dante installation exists; refusing to interfere with it.'
    printf 'Previous inactive Dante package will be left untouched; Ghost uses its new SOCKS5 backend.\n'
fi
for path in "$PASSFILE" "$AUTH_HELPER" "$PAM_CONF" "$EXPORT" "$PASSWORD_TOOL" "$SOCKS_PROGRAM" "$SOCKS_UNIT" /etc/systemd/system/ghost-proxy-ips.service; do
  [[ ! -e "$path" && ! -L "$path" ]] || err "Existing Ghost configuration detected: $path"
done
# This installer does not modify addresses, interfaces, routes, gateways or DNS.
[[ -z $(ip -6 route show default) ]] || err 'IPv6 default routing detected. Use an IPv4-only LXC to guarantee IPv4 proxy egress.'

WORK=$(mktemp -d)
started=0
success=0
policy_owned=0
cleanup() {
  local status=$?
  if (( policy_owned == 1 )); then rm -f "$POLICY"; fi
  if (( started == 1 && success == 0 )); then
    for service in haproxy.service squid.service ghost-socks5.service; do
        systemctl disable --now "$service" >/dev/null 2>&1 || true
    done
    [[ ! -f "$WORK/squid.original" ]] || cp -p "$WORK/squid.original" "$SQUID_CONF"
    [[ ! -f "$WORK/haproxy.original" ]] || cp -p "$WORK/haproxy.original" "$HAPROXY_CONF"
    rm -f "$PASSFILE" "$SOCKS_PROGRAM" "$SOCKS_UNIT" "$EXPORT" "$PASSWORD_TOOL"
    systemctl daemon-reload >/dev/null 2>&1 || true
    printf '\nInstallation failed. Proxy services stopped; packages may remain installed.\n' >&2
  fi
  rm -rf "$WORK"
  return "$status"
}
trap cleanup EXIT

# Read only existing, usable IPv4 addresses from LXC.
ip -j -4 addr show | python3 -c '
import ipaddress, json, sys
seen = set()
for interface in json.load(sys.stdin):
    for item in interface.get("addr_info", []):
        if item.get("family") != "inet": continue
        a = ipaddress.IPv4Address(item["local"])
        if a.is_loopback or a.is_multicast or a.is_link_local or a.is_unspecified or a.is_reserved: continue
        if a not in seen:
            print(a)
            seen.add(a)
' > "$WORK/local"
mapfile -t EXISTING_IPS < "$WORK/local"
(( ${#EXISTING_IPS[@]} > 0 )) || err 'No usable IPv4 address is already configured inside the LXC.'

say 'GHOST SINGLE USER PROXY v3.5'
printf 'Existing IPv4 address(es):\n'
printf '  %s\n' "${EXISTING_IPS[@]}"
if (( ${#EXISTING_IPS[@]} == 1 )); then
  PROXY_IP=${EXISTING_IPS[0]}
  printf 'Using existing IP automatically: %s\n' "$PROXY_IP"
else
  # Auto-select the IPv4 source used by the existing default route.
  # route get is a local kernel lookup; it does not send traffic or add routes.
  PROXY_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}' || true)
  [[ -n "$PROXY_IP" ]] && grep -Fxq "$PROXY_IP" "$WORK/local" || err 'Multiple existing IPv4 addresses; no unambiguous routed source found. Configure the intended IPv4 in the LXC first.'
  printf 'Using existing default-route source IPv4: %s\n' "$PROXY_IP"
fi

# Generate one deterministic username from the selected, already assigned IP.
# Example: 103.124.209.56 -> ghost103proxy56 (first and last IPv4 octets).
derive_username() {
    local first second third last
    IFS=. read -r first second third last <<< "$1"
    printf 'ghost%sproxy%s' "$first" "$last"
}
USERNAME=$(derive_username "$PROXY_IP")
[[ "$USERNAME" =~ ^ghost[0-9]{1,3}proxy[0-9]{1,3}$ ]] || err 'Could not derive username from the selected IPv4 address.'
printf 'Generated username: %s\n' "$USERNAME"

# Avoid conflicting listeners, including wildcard listeners.
for port in "$PROXY_PORT" "$HTTP_BACKEND_PORT" "$SOCKS_BACKEND_PORT"; do
  if [[ -n $(ss -H -ltn "sport = :$port") ]]; then
    err "Port $port is already in use."
  fi
done

printf '\nIP: %s\nUsername: %s\nHTTP/HTTPS/SOCKS5: %s\nAccess: Public IPv4 (authentication required)\n' "$PROXY_IP" "$USERNAME" "$PROXY_PORT"
printf 'No IP will be added, removed or modified.\n'
printf 'Starting automatic installation (public access, authentication mandatory).\n'

started=1
say 'Installing HAProxy, Squid and Python bcrypt from the distribution repositories'
# If no local policy exists, temporarily stop package install scripts from
# starting the proxies before authentication and access rules are ready.
if [[ ! -e "$POLICY" && ! -L "$POLICY" ]]; then
  cat > "$POLICY" <<'POLICYFILE'
#!/bin/sh
case "$1" in
  squid|squid.service|danted|danted.service|haproxy|haproxy.service) exit 101 ;;
  *) exit 0 ;;
esac
POLICYFILE
  chmod 0755 "$POLICY"
  policy_owned=1
fi
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends squid haproxy apache2-utils python3 python3-bcrypt curl ca-certificates
if (( policy_owned == 1 )); then
  rm -f "$POLICY"
  policy_owned=0
fi
systemctl stop haproxy.service squid.service
[[ -f "$SQUID_CONF" && -f "$HAPROXY_CONF" ]] || err 'Expected proxy configuration files are unavailable.'
cp -p "$SQUID_CONF" "$WORK/squid.original"
cp -p "$HAPROXY_CONF" "$WORK/haproxy.original"
[[ -x "$NCSA" ]] || err 'Squid basic authentication helper not found.'
/usr/bin/python3 -I -c 'import bcrypt' || err 'Python bcrypt unavailable.'
command -v haproxy >/dev/null || err 'HAProxy executable unavailable.'

# Exactly 8 cryptographically random ASCII letters/digits, including both.
PASSWORD=$(python3 - <<'PY'
import secrets, string
alphabet = string.ascii_letters + string.digits
while True:
    p = "".join(secrets.choice(alphabet) for _ in range(8))
    if any(c.isalpha() for c in p) and any(c.isdigit() for c in p):
        print(p)
        break
PY
)
printf '%s\n' "$PASSWORD" | htpasswd -B -C 9 -c -i "$PASSFILE" "$USERNAME" >/dev/null
chown root:proxy "$PASSFILE"
chmod 0640 "$PASSFILE"

# Direct SOCKS5 authentication: no Linux login account and no Dante PAM.
install -d -m 0755 /usr/local/libexec
cat > "$SOCKS_PROGRAM" <<'SOCKSPY'
#!/usr/bin/python3 -I
# GHOST SOCKS5 BACKEND v3.5
"""Local-only SOCKS5 CONNECT with explicit, shared bcrypt authentication."""
import asyncio
import bcrypt
import concurrent.futures
import hmac
import ipaddress
import logging
import os
from pathlib import Path
import re
import socket
import struct
import sys

DB = Path("/etc/squid/ghost-proxy.passwd")
AUTH_TIMEOUT = 15
CONNECT_TIMEOUT = 10
IDLE_TIMEOUT = 600
MAX_CONNECTIONS = 1000
AUTH_WORKERS = min(4, max(1, os.cpu_count() or 1))
LOG = logging.getLogger("ghost-socks5")


class SocksError(Exception):
    def __init__(self, status):
        self.status = status


def verify(db, username, password):
    """Fail closed on any invalid record or unreadable password database."""
    if not re.fullmatch(rb"ghost[0-9]{1,3}proxy[0-9]{1,3}", username):
        return False
    if not re.fullmatch(rb"[A-Za-z0-9]{8}", password):
        return False
    try:
        lines = db.read_bytes().splitlines()
        if len(lines) != 1:
            return False
        name, sep, hashed = lines[0].partition(b":")
        if not sep or not hmac.compare_digest(username, name):
            return False
        if not re.fullmatch(rb"\$2[aby]\$09\$[./A-Za-z0-9]{53}", hashed):
            return False
        return bcrypt.checkpw(password, hashed)
    except (ValueError, OSError):
        return False


async def send(writer, data):
    writer.write(data)
    await writer.drain()


async def authenticate(reader, writer, db, executor, slots):
    version, nmethods = await reader.readexactly(2)
    if version != 5 or nmethods == 0:
        return False
    methods = await reader.readexactly(nmethods)
    if 2 not in methods:
        await send(writer, b"\x05\xff")
        return False
    await send(writer, b"\x05\x02")
    version, nuser = await reader.readexactly(2)
    if version != 1 or not nuser:
        await send(writer, b"\x01\x01")
        return False
    username = await reader.readexactly(nuser)
    npass = (await reader.readexactly(1))[0]
    password = await reader.readexactly(npass)
    # bcrypt is CPU-intensive; do not block the asyncio relay loop.
    async with slots:
        ok = await asyncio.get_running_loop().run_in_executor(
            executor, verify, db, username, password
        )
    # An RFC1929 success is emitted ONLY after bcrypt verified the password.
    await send(writer, b"\x01\x00" if ok else b"\x01\x01")
    return ok


async def request(reader):
    version, cmd, reserved, atyp = await reader.readexactly(4)
    if version != 5 or reserved != 0:
        raise SocksError(1)
    if cmd != 1:
        raise SocksError(7)
    if atyp == 1:
        host = socket.inet_ntoa(await reader.readexactly(4))
    elif atyp == 3:
        length = (await reader.readexactly(1))[0]
        if not length:
            raise SocksError(4)
        try:
            host = (await reader.readexactly(length)).decode("ascii")
        except UnicodeError:
            raise SocksError(4)
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
            raise SocksError(4)
    else:
        raise SocksError(8)
    port = struct.unpack("!H", await reader.readexactly(2))[0]
    if port in (0, 25):
        raise SocksError(2)
    return host, port


def allowed_address(addr, source):
    a = ipaddress.IPv4Address(addr)
    return (a.is_global and not a.is_multicast and not a.is_reserved
            and not a.is_loopback and not a.is_link_local and not a.is_unspecified
            and a != ipaddress.IPv4Address(source))


async def dial(host, port, source):
    loop = asyncio.get_running_loop()
    try:
        records = await asyncio.wait_for(
            loop.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM),
            CONNECT_TIMEOUT,
        )
    except (OSError, asyncio.TimeoutError):
        raise SocksError(4)
    # Connect to the exact checked IPv4, not the domain again (DNS-rebinding safe).
    candidates = list(dict.fromkeys(item[4][0] for item in records))
    allowed = [addr for addr in candidates if allowed_address(addr, source)]
    if not allowed:
        raise SocksError(2)
    last_status = 4
    for addr in allowed[:4]:
        try:
            return await asyncio.wait_for(
                asyncio.open_connection(addr, port, family=socket.AF_INET,
                                        local_addr=(source, 0)),
                CONNECT_TIMEOUT,
            )
        except ConnectionRefusedError:
            last_status = 5
        except (OSError, asyncio.TimeoutError):
            last_status = 4
    raise SocksError(last_status)


async def reply(writer, status, bind=("0.0.0.0", 0)):
    await send(writer, b"\x05" + bytes([status]) + b"\x00\x01"
               + socket.inet_aton(bind[0]) + struct.pack("!H", bind[1]))


async def pipe(reader, writer):
    while True:
        data = await asyncio.wait_for(reader.read(65536), IDLE_TIMEOUT)
        if not data:
            if writer.can_write_eof():
                writer.write_eof()
            return
        await asyncio.wait_for(send(writer, data), IDLE_TIMEOUT)


async def relay(client_reader, client_writer, peer_reader, peer_writer):
    tasks = [asyncio.create_task(pipe(client_reader, peer_writer)),
             asyncio.create_task(pipe(peer_reader, client_writer))]
    try:
        await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def close(writer):
    if writer is not None:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 2)
        except (OSError, asyncio.TimeoutError):
            pass


class Server:
    def __init__(self, source, db=DB):
        self.source = source
        self.db = db
        self.active = 0
        self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=AUTH_WORKERS)
        self.auth_slots = asyncio.Semaphore(AUTH_WORKERS * 4)

    async def handle(self, reader, writer):
        if self.active >= MAX_CONNECTIONS:
            await close(writer)
            return
        self.active += 1
        peer = None
        try:
            # Limit outstanding bcrypt jobs and handshake lifetime.
            if not await asyncio.wait_for(
                authenticate(reader, writer, self.db, self.executor, self.auth_slots), AUTH_TIMEOUT
            ):
                return
            try:
                host, port = await asyncio.wait_for(request(reader), AUTH_TIMEOUT)
                remote, peer = await dial(host, port, self.source)
            except SocksError as e:
                await reply(writer, e.status)
                return
            await reply(writer, 0, peer.get_extra_info("sockname"))
            await relay(reader, writer, remote, peer)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        except Exception:
            LOG.exception("SOCKS5 connection error")
        finally:
            try:
                await close(peer)
                await close(writer)
            finally:
                self.active -= 1


async def main(source, port):
    ipaddress.IPv4Address(source)
    handler = Server(source)
    server = await asyncio.start_server(handler.handle, "127.0.0.1", port, backlog=256)
    LOG.info("Authenticated SOCKS5 backend listening on 127.0.0.1:%s", port)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    asyncio.run(main(sys.argv[1], int(sys.argv[2])))
SOCKSPY
chown root:root "$SOCKS_PROGRAM"
chmod 0755 "$SOCKS_PROGRAM"
cat > "$SOCKS_UNIT" <<UNIT
# GHOST SOCKS5 SERVICE v3.5
[Unit]
Description=Ghost authenticated SOCKS5 proxy backend
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
User=proxy
Group=proxy
ExecStart=/usr/bin/python3 -I $SOCKS_PROGRAM $PROXY_IP $SOCKS_BACKEND_PORT
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
LimitNOFILE=4096
[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 "$SOCKS_UNIT"
systemctl daemon-reload

say 'Generating single-IP HTTP/HTTPS and SOCKS5 configuration'
# Restricted destinations protect local networks and the LXC itself.
RESTRICTED=(0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4)
cat > "$WORK/squid.new" <<CONF
# GHOST SINGLE USER PROXY v3.5
visible_hostname ghost-proxy
http_port 127.0.0.1:$HTTP_BACKEND_PORT
auth_param basic program $NCSA $PASSFILE
auth_param basic realm GhostProxy
acl backend_local src 127.0.0.1/32
acl authenticated proxy_auth $USERNAME
acl Safe_ports port 80 443
acl SSL_ports port 443
acl CONNECT method CONNECT
acl restricted_destination dst ${RESTRICTED[*]} $PROXY_IP/32 ::1/128 fc00::/7 fe80::/10 ff00::/8
http_access deny !backend_local
http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access deny restricted_destination
http_access allow authenticated
http_access deny all
tcp_outgoing_address $PROXY_IP
cache deny all
CONF

# HAProxy is the only public listener. SOCKS5 starts with byte 0x05;
# HTTP and CONNECT requests use text. Inspect only the greeting, then relay.
# All client IPv4 addresses can connect. Both backends enforce authentication.
# Limit rapid connection floods without requiring any client-IP allowlist.
cat > "$WORK/haproxy.new" <<CONF
# GHOST SINGLE-PORT PROXY v3.5
global
    log stdout format raw local0
    user haproxy
    group haproxy
    maxconn 2000

defaults
    mode tcp
    log global
    option tcplog
    timeout connect 5s
    timeout client 10m
    timeout server 10m

frontend ghost_proxy
    bind $PROXY_IP:$PROXY_PORT
    stick-table type ip size 100k expire 1m store conn_rate(10s),conn_cur
    tcp-request connection track-sc0 src
    tcp-request connection reject if { sc0_conn_rate gt 100 }
    tcp-request connection reject if { sc0_conn_cur gt 64 }
    tcp-request inspect-delay 5s
    tcp-request content accept if { req.len gt 0 }
    tcp-request content reject if WAIT_END
    acl is_socks5 req.payload(0,1) -m bin 05
    use_backend ghost_socks if is_socks5
    default_backend ghost_http

backend ghost_http
    server squid 127.0.0.1:$HTTP_BACKEND_PORT

backend ghost_socks
    server ghost-socks5 127.0.0.1:$SOCKS_BACKEND_PORT
CONF

# Verify configurations before enabling any proxy service.
install -m 0644 "$WORK/squid.new" "$SQUID_CONF"
install -m 0644 "$WORK/haproxy.new" "$HAPROXY_CONF"
squid -k parse -f "$SQUID_CONF"
/usr/bin/python3 -I -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$SOCKS_PROGRAM"
haproxy -c -f "$HAPROXY_CONF"

say 'Checking shared bcrypt credentials'
printf '%s\n' "$PASSWORD" | htpasswd -vi "$PASSFILE" "$USERNAME" >/dev/null
BAD_PASSWORD="A0000000"
[[ "$PASSWORD" != "$BAD_PASSWORD" ]] || BAD_PASSWORD='B0000000'
if printf '%s\n' "$BAD_PASSWORD" | htpasswd -vi "$PASSFILE" "$USERNAME" >/dev/null 2>&1; then
  err 'Invalid password was accepted by the shared database.'
fi
# Verify Squid's real authentication helper against the same bcrypt record.
# The helper may append metadata, so examine the first response token.
helper_result=$(printf '%s %s\n' "$USERNAME" "$PASSWORD" | "$NCSA" "$PASSFILE")
[[ "$helper_result" == OK || "$helper_result" == OK\ * ]] || err 'Squid authentication helper rejected the correct password.'
helper_result=$(printf '%s %s\n' "$USERNAME" "$BAD_PASSWORD" | "$NCSA" "$PASSFILE")
[[ "$helper_result" == ERR || "$helper_result" == ERR\ * ]] || err 'Squid authentication helper did not reject the wrong password.'

systemctl enable --now squid.service ghost-socks5.service
systemctl is-active --quiet squid.service && systemctl is-active --quiet ghost-socks5.service || err 'Backend services failed to start.'
wait_listener() {
    local address="$1" port="$2" i
    for ((i=0; i<60; i++)); do
        if ss -H -ltn "sport = :$port" | awk '{print $4}' | grep -Fxq "$address:$port"; then
            return 0
        fi
        sleep 0.5
    done
    err "Listener did not become ready: $address:$port"
}
wait_listener 127.0.0.1 "$HTTP_BACKEND_PORT"
wait_listener 127.0.0.1 "$SOCKS_BACKEND_PORT"
# Validate the real SOCKS server before enabling the public entry point.
printf '%s\n' "$PASSWORD" | /usr/bin/python3 -c '
import socket, sys
user = sys.argv[1].encode("ascii")
correct = sys.stdin.buffer.read().strip()
wrong = b"A0000000" if correct != b"A0000000" else b"B0000000"
def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n-len(data))
        if not chunk:
            raise RuntimeError("SOCKS connection closed before authentication reply")
        data += chunk
    return data
for name, pw, expected in ((user, correct, b"\x01\x00"), (user, wrong, b"\x01\x01"), (b"invaliduser", correct, b"\x01\x01")):
    with socket.create_connection(("127.0.0.1", int(sys.argv[2])), timeout=12) as sock:
        sock.sendall(b"\x05\x01\x02")
        if recv_exact(sock, 2) != b"\x05\x02":
            sys.exit("SOCKS backend method test failed")
        sock.sendall(b"\x01" + bytes([len(name)]) + name + bytes([len(pw)]) + pw)
        if recv_exact(sock, 2) != expected:
            sys.exit("SOCKS backend credential test failed")
print("PASS: SOCKS backend accepts only the configured credentials.")
' "$USERNAME" "$SOCKS_BACKEND_PORT"
systemctl enable --now haproxy.service
systemctl is-active --quiet haproxy.service || err 'HAProxy failed to start.'
wait_listener "$PROXY_IP" "$PROXY_PORT"
ss -H -ltn | awk '{print $4}' > "$WORK/listeners"
grep -Fxq "127.0.0.1:$HTTP_BACKEND_PORT" "$WORK/listeners" || err 'HTTP/HTTPS backend listener not found.'
grep -Fxq "127.0.0.1:$SOCKS_BACKEND_PORT" "$WORK/listeners" || err 'SOCKS5 backend listener not found.'
grep -Fxq "$PROXY_IP:$PROXY_PORT" "$WORK/listeners" || err 'Public port 8000 listener not found.'
# Prove the two backend ports are loopback-only, not accidentally exposed.
for port in "$HTTP_BACKEND_PORT" "$SOCKS_BACKEND_PORT"; do
    while IFS= read -r addr; do
        [[ "$addr" == "127.0.0.1:$port" ]] || err "Unexpected exposed backend listener: $addr"
    done < <(ss -H -ltn "sport = :$port" | awk '{print $4}')
done

# Verify that the public listener routes both protocols AND refuses anonymous
# access. Local TCP tests do not require fetching a remote website.
say 'Testing authentication through public port 8000'
python3 - "$PROXY_IP" "$PROXY_PORT" "$USERNAME" 3<<<"$PASSWORD" <<'PYTEST'
import os
import socket
import sys

host, port, username = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode("ascii")
with os.fdopen(3, "rb") as f:
    password = f.read().strip()

def connect():
    s = socket.create_connection((host, port), timeout=12)
    s.settimeout(12)
    return s

def recv_exact(s, n):
    value = b""
    while len(value) < n:
        buf = s.recv(n - len(value))
        if not buf:
            break
        value += buf
    return value

# Exercise the HTTP and HTTPS CONNECT branches without giving credentials.
for request in (
    b"GET http://1.1.1.1/ HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n",
    b"CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\nConnection: close\r\n\r\n",
):
    with connect() as sock:
        sock.sendall(request)
        reply = b""
        while b"\r\n" not in reply and len(reply) < 4096:
            data = sock.recv(512)
            if not data:
                break
            reply += data
        status = reply.split(b"\r\n", 1)[0].split()
        if len(status) < 2 or status[1] != b"407":
            sys.exit("HTTP/HTTPS anonymous challenge test failed: expected 407.")

# Confirm SOCKS5 does not offer no-auth access.
with connect() as sock:
    sock.sendall(b"\x05\x01\x00")
    try:
        reply = recv_exact(sock, 2)
    except ConnectionResetError:
        reply = b""
    if reply not in (b"", b"\x05\xff"):
        sys.exit("SOCKS5 anonymous authentication was not rejected.")

def socks_auth(name, pw, expected):
    with connect() as sock:
        sock.sendall(b"\x05\x01\x02")
        if recv_exact(sock, 2) != b"\x05\x02":
            sys.exit("SOCKS5 username/password method was not offered.")
        sock.sendall(b"\x01" + bytes([len(name)]) + name + bytes([len(pw)]) + pw)
        result = recv_exact(sock, 2)
        if result != expected:
            sys.exit("SOCKS5 authentication reply did not match expected result.")
        if expected == b"\x01\x00":
            # Prove the authenticated CONNECT command is interpreted, and
            # restricted local destinations cannot be reached.
            sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50")
            if recv_exact(sock, 10)[:2] != b"\x05\x02":
                sys.exit("SOCKS5 restricted-destination test failed.")
        else:
            try:
                trailing = sock.recv(1)
            except ConnectionResetError:
                trailing = b""
            if trailing != b"":
                sys.exit("SOCKS5 invalid credentials did not close the connection.")

wrong = b"A0000000" if password != b"A0000000" else b"B0000000"
socks_auth(username, password, b"\x01\x00")
socks_auth(username, wrong, b"\x01\x01")
socks_auth(b"invaliduser", password, b"\x01\x01")
print("PASS: HTTP/HTTPS challenge; SOCKS5 correct password, wrong password, wrong user, and local-network protection.")
PYTEST

{
  printf 'IP=%s\nUSERNAME=%s\nPASSWORD=%s\n' "$PROXY_IP" "$USERNAME" "$PASSWORD"
  printf 'HTTP=%s:%s:%s:%s\n' "$PROXY_IP" "$PROXY_PORT" "$USERNAME" "$PASSWORD"
  printf 'HTTPS_CONNECT=%s:%s:%s:%s\n' "$PROXY_IP" "$PROXY_PORT" "$USERNAME" "$PASSWORD"
  printf 'SOCKS5=%s:%s:%s:%s\n' "$PROXY_IP" "$PROXY_PORT" "$USERNAME" "$PASSWORD"
} > "$EXPORT"
chmod 0600 "$EXPORT"
install_password_tool
configure_ubuntu_password_policy || printf 'WARNING: Custom Ubuntu login password policy left unchanged. Proxy installation can still complete.\n' >&2
success=1

printf '\n\033[1;32mGHOST PROXY v3.5.2 READY\033[0m\n'
printf 'IP:           %s\nHTTP/HTTPS/SOCKS5: %s\nUsername:     %s\nPassword:     %s\n' "$PROXY_IP" "$PROXY_PORT" "$USERNAME" "$PASSWORD"
printf 'Access:       Public IPv4; username/password required\nDetails:      %s\n' "$EXPORT"
printf '\nTest from any client (replace YOUR_PASSWORD):\n'
printf "curl -x http://%s:%s --proxy-user '%s:YOUR_PASSWORD' https://api.ipify.org\\n" "$PROXY_IP" "$PROXY_PORT" "$USERNAME"
printf "curl -x socks5h://%s:%s --proxy-user '%s:YOUR_PASSWORD' https://api.ipify.org\\n" "$PROXY_IP" "$PROXY_PORT" "$USERNAME"
printf '\nAll three support port 8000; HTTPS uses HTTP CONNECT, SOCKS5 uses TCP CONNECT.\n'
printf 'Original client TCP connection IPs appear in HAProxy logs; backend proxy logs see 127.0.0.1.\n'
printf 'Warning: HTTP Basic and SOCKS5 credentials are not encrypted between client and proxy; use a VPN or trusted connection when possible.\n'\nprintf 'Per-source limits: 100 new TCP connections/10 seconds, 64 concurrent connections.\n'
printf 'Check services: systemctl status haproxy squid ghost-socks5 --no-pager\n'
printf 'Change password anytime: ghost-proxy-password\n'
printf 'Generate random password: ghost-proxy-password --random\n'
printf 'Show credentials: ghost-proxy-password --show\n'

# The final credential line is easy to copy; redirection stays machine-readable.
if [[ -t 1 ]]; then
    printf '\n\033[1;32m%s:%s:%s:%s\033[0m\n' "$PROXY_IP" "$PROXY_PORT" "$USERNAME" "$PASSWORD"
else
    printf '\n%s:%s:%s:%s\n' "$PROXY_IP" "$PROXY_PORT" "$USERNAME" "$PASSWORD"
fi
