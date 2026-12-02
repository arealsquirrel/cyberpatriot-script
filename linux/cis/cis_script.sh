#!/usr/bin/env bash
# CIS Linux Mint 22 Benchmark - Section 1: Initial Setup
set -uo pipefail

CIS_LEVEL="${CIS_LEVEL:-1}"

echo "[1.1.1] Disabling unused filesystem kernel modules..."
L1_FS_MODS=("cramfs" "freevxfs" "hfs" "hfsplus" "jffs2")
L2_FS_MODS=("overlay" "squashfs" "udf" "usb-storage")

disable_module() {
    local mod="$1"
    local conf_mod="${mod//-/_}"
    local conf_file="/etc/modprobe.d/60-${mod}.conf"

    modprobe -r "$mod" 2>/dev/null || true
    rmmod "$mod" 2>/dev/null || true

    touch "$conf_file"
    if ! grep -Pq "^\h*install\h+${conf_mod}\h+/bin/(false|true)\b" "$conf_file"; then
        printf '%s\n' "install ${conf_mod} /bin/false" >> "$conf_file"
    fi
    if ! grep -Pq "^\h*blacklist\h+${conf_mod}\b" "$conf_file"; then
        printf '%s\n' "blacklist ${conf_mod}" >> "$conf_file"
    fi
}

for m in "${L1_FS_MODS[@]}"; do disable_module "$m"; done
if [[ "$CIS_LEVEL" -ge 2 ]]; then
    for m in "${L2_FS_MODS[@]}"; do disable_module "$m"; done
fi

echo "[1.1.2] Configuring filesystem partitions and mount options..."
# 1.1.2.1.1 Ensure systemd tmp.mount is unmasked
systemctl unmask tmp.mount 2>/dev/null || true

# Helper to add mount options to existing entries in /etc/fstab and remount
add_fstab_opts() {
    local mp="$1"
    local opts="$2"
    if findmnt -kn "$mp" &>/dev/null && grep -Pq "^\h*[^#]+\h+${mp}\h+" /etc/fstab; then
        for opt in ${opts//,/ }; do
            if ! awk -v mp="$mp" '$2 == mp {print $4}' /etc/fstab | grep -Pq "\b${opt}\b"; then
                awk -v mp="$mp" -v opt="$opt" '
                    $0 !~ /^\s*#/ && $2 == mp { $4 = $4 "," opt }
                    { print }
                ' /etc/fstab > /etc/fstab.cis.tmp && mv /etc/fstab.cis.tmp /etc/fstab
            fi
        done
        mount -o remount "$mp" 2>/dev/null || true
    fi
}

add_fstab_opts "/tmp" "nodev,nosuid,noexec"
add_fstab_opts "/dev/shm" "nodev,nosuid,noexec"
add_fstab_opts "/home" "nodev,nosuid"
add_fstab_opts "/var" "nodev,nosuid"
add_fstab_opts "/var/tmp" "nodev,nosuid,noexec"
add_fstab_opts "/var/log" "nodev,nosuid,noexec"
add_fstab_opts "/var/log/audit" "nodev,nosuid,noexec"

echo "[1.2.2.2] Enabling Mint Update automatic upgrades..."
if command -v mintupdate-automation &>/dev/null; then
    mintupdate-automation upgrade enable || true
fi

echo "[1.3.1] Configuring AppArmor..."
apt-get update -y
apt-get install -y apparmor apparmor-utils

# 1.3.1.2 Enable AppArmor in GRUB
if [[ -f /etc/default/grub ]]; then
    for param in "apparmor=1" "security=apparmor"; do
        if ! grep -Pq "^\h*GRUB_CMDLINE_LINUX=.*\b${param}\b" /etc/default/grub; then
            sed -ri "s/^(GRUB_CMDLINE_LINUX=\"[^\"]*)\"/\1 ${param}\"/" /etc/default/grub
            sed -ri 's/GRUB_CMDLINE_LINUX="\s+/GRUB_CMDLINE_LINUX="/' /etc/default/grub
        fi
    done
    update-grub
fi

# 1.3.1.3 & 1.3.1.4 Set AppArmor profiles to enforce mode
aa-enforce /etc/apparmor.d/* 2>/dev/null || true

echo "[1.4.2] Securing bootloader configuration permissions..."
if [[ -f /boot/grub/grub.cfg ]]; then
    chown root:root /boot/grub/grub.cfg
    chmod u-x,go-rwx /boot/grub/grub.cfg
fi
# Note: 1.4.1 (Bootloader password) requires interactive password entry via
# grub-mkpasswd-pbkdf2 and is omitted from unattended execution to prevent boot lockouts.

echo "[1.5] Configuring additional process hardening..."
mkdir -p /etc/sysctl.d
# Clean conflicting settings in /etc/sysctl.d/*.conf
while IFS= read -r -d $'\0' l_file; do
    sed -ri '/^\s*(kernel\.randomize_va_space|kernel\.yama\.ptrace_scope|fs\.suid_dumpable)\s*=/s/^/# /' "$l_file"
done < <(find /etc/sysctl.d/ -type f -name '*.conf' -print0)

cat << 'EOF' > /etc/sysctl.d/60-kernel_sysctl.conf
kernel.randomize_va_space = 2
kernel.yama.ptrace_scope = 1
fs.suid_dumpable = 0
EOF
sysctl --system

# 1.5.4 Core file size
mkdir -p /etc/security/limits.d
sed -ri '/^\s*[^#\n\r]+\s+hard\s+core\s+([1-9][0-9]*)/s/^/# /' /etc/security/limits.conf /etc/security/limits.d/* 2>/dev/null || true
printf '%s\n' "* hard core 0" > /etc/security/limits.d/60-limits.conf

# 1.5.5 Ensure prelink is not installed
if dpkg-query -s prelink &>/dev/null; then
    prelink -ua 2>/dev/null || true
    apt-get purge -y prelink
fi

# 1.5.6 Disable Automatic Error Reporting (Apport)
if [[ -f /etc/default/apport ]]; then
    sed -ri 's/^\s*enabled\s*=.*/enabled=0/' /etc/default/apport
fi
systemctl stop apport.service 2>/dev/null || true
systemctl mask apport.service 2>/dev/null || true

echo "[1.6] Configuring command line warning banners..."
BANNER_TEXT="Authorized users only. All activity may be monitored and reported."
rm -f /etc/motd
echo "$BANNER_TEXT" > /etc/issue
echo "$BANNER_TEXT" > /etc/issue.net
chown root:root "$(readlink -e /etc/issue)" "$(readlink -e /etc/issue.net)"
chmod u-x,go-wx "$(readlink -e /etc/issue)" "$(readlink -e /etc/issue.net)"

echo "[1.7] Configuring Cinnamon Desktop & LightDM..."
# 1.7.1 Hide user list in LightDM
mkdir -p /etc/lightdm/lightdm.conf.d
cat << 'EOF' > /etc/lightdm/lightdm.conf.d/60-greeter-hide-users.conf
[Seat:*]
greeter-hide-users=true
EOF

# 1.7.2 & 1.7.3 Configure system-wide Cinnamon dconf / gsettings defaults
mkdir -p /etc/dconf/profile /etc/dconf/db/local.d
if [[ ! -f /etc/dconf/profile/user ]]; then
    cat << 'EOF' > /etc/dconf/profile/user
user-db:user
system-db:local
EOF
fi

cat << 'EOF' > /etc/dconf/db/local.d/00-cis-cinnamon
[org/cinnamon/desktop/screensaver]
lock-delay=uint32 5

[org/cinnamon/desktop/session]
idle-delay=uint32 900

[org/cinnamon/desktop/media-handling]
autorun-never=true
EOF
dconf update 2>/dev/null || true

# CIS Linux Mint 22 Benchmark - Section 2: Services
set -uo pipefail

CIS_LEVEL="${CIS_LEVEL:-1}"

disable_or_purge_service() {
    local pkg="$1"
    shift
    local units=("$@")
    local action="${ACTION_MODE:-mask}" # 'mask' is safest to avoid breaking Mint desktop dependencies

    for unit in "${units[@]}"; do
        systemctl stop "$unit" 2>/dev/null || true
        systemctl mask "$unit" 2>/dev/null || true
    done

    if [[ "$action" == "purge" ]] && dpkg-query -s "$pkg" &>/dev/null; then
        apt-get purge -y "$pkg" || true
    fi
}

echo "[2.1] Hardening server services..."
# Level 1 Server Services (Stopped and Masked to protect dependencies like Timeshift/Samba libs)
# disable_or_purge_service "isc-dhcp-server" "isc-dhcp-server.service" "isc-dhcp-server6.service"
# disable_or_purge_service "bind9" "named.service"
# disable_or_purge_service "dnsmasq" "dnsmasq.service"
# disable_or_purge_service "vsftpd" "vsftpd.service"
# disable_or_purge_service "slapd" "slapd.service"
# disable_or_purge_service "dovecot-imapd" "dovecot.socket" "dovecot.service"
# disable_or_purge_service "nfs-kernel-server" "nfs-server.service"
# disable_or_purge_service "ypserv" "ypserv.service"
# disable_or_purge_service "openssh-server" "ssh.socket" "ssh.service"
# disable_or_purge_service "rpcbind" "rpcbind.socket" "rpcbind.service"
# disable_or_purge_service "rsync" "rsync.service"
# disable_or_purge_service "samba" "smbd.service"
# disable_or_purge_service "snmpd" "snmpd.service"
# disable_or_purge_service "tftpd-hpa" "tftpd-hpa.service"
# disable_or_purge_service "squid" "squid.service"
# disable_or_purge_service "apache2" "apache2.socket" "apache2.service"
# disable_or_purge_service "nginx" "nginx.service"
# disable_or_purge_service "xinetd" "xinetd.service"

# Level 2 Server Services (autofs, avahi-daemon, cups printing)
if [[ "$CIS_LEVEL" -ge 2 ]]; then
    disable_or_purge_service "autofs" "autofs.service"
    disable_or_purge_service "avahi-daemon" "avahi-daemon.socket" "avahi-daemon.service"
    disable_or_purge_service "cups" "cups.socket" "cups.service"
fi

# Note: 2.1.21 (xserver-common) is intentionally skipped because Linux Mint is a GUI workstation.

echo "[2.1.22] Ensuring Mail Transfer Agent (Postfix) is local-only..."
if [[ -f /etc/postfix/main.cf ]]; then
    postconf -e "inet_interfaces = loopback-only"
    systemctl restart postfix 2>/dev/null || true
fi

echo "[2.2] Purging insecure client packages..."
CLIENT_PKGS=("nis" "rsh-redone-client" "talk" "telnet" "inetutils-telnet" "ldap-utils" "ftp" "tnftp")
for pkg in "${CLIENT_PKGS[@]}"; do
    if dpkg-query -s "$pkg" &>/dev/null; then
        apt-get purge -y "$pkg"
    fi
done

echo "[2.3] Configuring systemd-timesyncd time synchronization..."
# Ensure single time sync daemon (use systemd-timesyncd by default unless chrony is active)
if ! systemctl is-active chrony.service &>/dev/null; then
    mkdir -p /etc/systemd/timesyncd.conf.d
    cat << 'EOF' > /etc/systemd/timesyncd.conf.d/60-timesyncd.conf
[Time]
NTP=time.nist.gov
FallbackNTP=time-a-g.nist.gov time-b-g.nist.gov time-c-g.nist.gov
EOF
    systemctl unmask systemd-timesyncd.service
    systemctl --now enable systemd-timesyncd.service
    systemctl reload-or-restart systemd-timesyncd.service
fi

echo "[2.4.1] Configuring cron permissions..."
if dpkg-query -s cron &>/dev/null; then
    systemctl unmask cron.service
    systemctl --now enable cron.service

    [[ -f /etc/crontab ]] && chown root:root /etc/crontab && chmod og-rwx /etc/crontab
    for dir in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.yearly /etc/cron.d; do
        if [[ -d "$dir" ]]; then
            chown root:root "$dir"
            chmod og-rwx "$dir"
        fi
    done

    # 2.4.1.9 Configure /etc/cron.allow and /etc/cron.deny
    touch /etc/cron.allow
    chmod u-x,g-wx,o-rwx /etc/cron.allow
    if grep -Pq '^\h*crontab:' /etc/group; then
        chown root:crontab /etc/cron.allow
    else
        chown root:root /etc/cron.allow
    fi
    if [[ -e /etc/cron.deny ]]; then
        chmod u-x,g-wx,o-rwx /etc/cron.deny
        grep -Pq '^\h*crontab:' /etc/group && chown root:crontab /etc/cron.deny || chown root:root /etc/cron.deny
    fi
fi

echo "[2.4.2] Configuring at permissions..."
if dpkg-query -s at &>/dev/null; then
    grep -Pq '^daemon\b' /etc/group && l_group="daemon" || l_group="root"
    touch /etc/at.allow
    chown root:"$l_group" /etc/at.allow
    chmod u-x,g-wx,o-rwx /etc/at.allow
    if [[ -e /etc/at.deny ]]; then
        chown root:"$l_group" /etc/at.deny
        chmod u-x,g-wx,o-rwx /etc/at.deny
    fi
fi

# CIS Linux Mint 22 Benchmark - Section 3: Network
set -uo pipefail

CIS_LEVEL="${CIS_LEVEL:-1}"

if [[ "$CIS_LEVEL" -ge 2 ]]; then
    echo "[3.1.2] Disabling Bluetooth services (Level 2)..."
    systemctl stop bluetooth.service 2>/dev/null || true
    systemctl mask bluetooth.service 2>/dev/null || true
fi

echo "[3.2] Disabling uncommon network protocol kernel modules..."
NET_MODS=("dccp" "tipc" "rds" "sctp")
for mod in "${NET_MODS[@]}"; do
    modprobe -r "$mod" 2>/dev/null || true
    rmmod "$mod" 2>/dev/null || true
    conf_file="/etc/modprobe.d/60-${mod}.conf"
    touch "$conf_file"
    grep -Pq "^\h*install\h+${mod}\h+" "$conf_file" || printf '%s\n' "install ${mod} /bin/false" >> "$conf_file"
    grep -Pq "^\h*blacklist\h+${mod}\b" "$conf_file" || printf '%s\n' "blacklist ${mod}" >> "$conf_file"
done

echo "[3.3] Configuring network kernel parameters (sysctl)..."
mkdir -p /etc/sysctl.d

cat << 'EOF' > /etc/sysctl.d/60-netipv4_sysctl.conf
# 3.3.1 Disable IP forwarding
net.ipv4.ip_forward = 0
# 3.3.2 Disable packet redirect sending
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
# 3.3.3 Ignore bogus ICMP responses
net.ipv4.icmp_ignore_bogus_error_responses = 1
# 3.3.4 Ignore broadcast ICMP requests
net.ipv4.icmp_echo_ignore_broadcasts = 1
# 3.3.5 Do not accept ICMP redirects
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
# 3.3.6 Do not accept secure ICMP redirects
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
# 3.3.7 Enable reverse path filtering
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
# 3.3.8 Do not accept source routed packets
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
# 3.3.9 Log suspicious packets
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
# 3.3.10 Enable TCP SYN cookies
net.ipv4.tcp_syncookies = 1
EOF

cat << 'EOF' > /etc/sysctl.d/60-netipv6_sysctl.conf
# 3.3.1 Disable IPv6 forwarding
net.ipv6.conf.all.forwarding = 0
# 3.3.5 Do not accept IPv6 ICMP redirects
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
# 3.3.8 Do not accept IPv6 source routed packets
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
# 3.3.11 Do not accept IPv6 router advertisements
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
EOF

# If UFW's sysctl file exists, align overlapping keys so it doesn't override /etc/sysctl.d/
if [[ -f /etc/ufw/sysctl.conf ]]; then
    sed -ri 's/^\s*(net\/ipv4\/ip_forward)\s*=.*/\1=0/' /etc/ufw/sysctl.conf
    sed -ri 's/^\s*(net\/ipv6\/conf\/default\/forwarding)\s*=.*/\1=0/' /etc/ufw/sysctl.conf
    sed -ri 's/^\s*(net\/ipv6\/conf\/all\/forwarding)\s*=.*/\1=0/' /etc/ufw/sysctl.conf
    sed -ri 's/^\s*(net\/ipv4\/conf\/(all|default)\/(accept_redirects|secure_redirects|send_redirects|accept_source_route))\s*=.*/\1=0/' /etc/ufw/sysctl.conf
    sed -ri 's/^\s*(net\/ipv6\/conf\/(all|default)\/(accept_redirects|accept_source_route|accept_ra))\s*=.*/\1=0/' /etc/ufw/sysctl.conf
fi

sysctl --system
sysctl -w net.ipv4.route.flush=1 2>/dev/null || true
sysctl -w net.ipv6.route.flush=1 2>/dev/null || true

# CIS Linux Mint 22 Benchmark - Sections 4 & 5: Firewall & Access Control
set -uo pipefail

echo "[4.1] Configuring Uncomplicated Firewall (UFW / GUFW)..."
apt-get install -y ufw gufw
systemctl unmask ufw.service
systemctl --now enable ufw.service
ufw default deny incoming
ufw default allow outgoing
ufw default deny routed
ufw --force enable

echo "[5.1] Configuring privilege escalation (sudo & su)..."
apt-get install -y sudo
mkdir -p /etc/sudoers.d
cat << 'EOF' > /etc/sudoers.d/60-cis_sudo
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults timestamp_timeout=15
EOF
chmod 0440 /etc/sudoers.d/60-cis_sudo

# 5.1.7 Restrict access to 'su' via group 'sugroup'
groupadd -f sugroup
if [[ -f /etc/pam.d/su ]]; then
    if ! grep -Pq '^\h*auth\h+required\h+pam_wheel\.so\h+use_uid\h+group=sugroup\b' /etc/pam.d/su; then
        sed -ri '/^\s*#\s*auth\s+required\s+pam_wheel\.so/a auth       required   pam_wheel.so use_uid group=sugroup' /etc/pam.d/su
    fi
fi

echo "[5.2] Configuring PAM packages and arguments..."
apt-get install -y libpam-runtime libpam-modules libpam-pwquality

# 5.2.3.1 Configure /etc/security/faillock.conf
if [[ -f /etc/security/faillock.conf ]]; then
    sed -ri 's/^\s*#?\s*deny\s*=.*/deny = 5/' /etc/security/faillock.conf
    sed -ri 's/^\s*#?\s*unlock_time\s*=.*/unlock_time = 900/' /etc/security/faillock.conf
    sed -ri 's/^\s*#?\s*even_deny_root/even_deny_root/' /etc/security/faillock.conf
fi

# 5.2.3.2 Configure /etc/security/pwquality.conf
mkdir -p /etc/security/pwquality.conf.d
cat << 'EOF' > /etc/security/pwquality.conf.d/60-cis_pwquality.conf
difok = 2
minlen = 14
maxrepeat = 3
maxsequence = 3
dictcheck = 1
enforcing = 1
enforce_for_root
EOF

echo "[5.3.1] Configuring shadow password suite parameters (/etc/login.defs)..."
if [[ -f /etc/login.defs ]]; then
    sed -ri 's/^\s*PASS_MAX_DAYS\s+.*/PASS_MAX_DAYS   365/' /etc/login.defs
    sed -ri 's/^\s*PASS_MIN_DAYS\s+.*/PASS_MIN_DAYS   1/' /etc/login.defs
    sed -ri 's/^\s*PASS_WARN_AGE\s+.*/PASS_WARN_AGE   7/' /etc/login.defs
    sed -ri 's/^\s*ENCRYPT_METHOD\s+.*/ENCRYPT_METHOD  YESCRYPT/' /etc/login.defs
    sed -ri 's/^\s*UMASK\s+.*/UMASK           027/' /etc/login.defs
fi
useradd -D -f 45

echo "[5.3.3] Configuring user default environment (nologin, TMOUT, umask)..."
# 5.3.3.1 Remove nologin from /etc/shells
if [[ -f /etc/shells ]]; then
    sed -ri '/\/nologin\b/d' /etc/shells
fi

# 5.3.3.2 & 5.3.3.3 Configure shell timeout and umask
cat << 'EOF' > /etc/profile.d/60-cis_env.sh
umask 027
TMOUT=900
readonly TMOUT
export TMOUT
EOF
chmod 0644 /etc/profile.d/60-cis_env.sh

# CIS Linux Mint 22 Benchmark - Sections 6 & 7: Logging, Auditing & Maintenance
set -uo pipefail

echo "[6.1] Configuring systemd-journald..."
mkdir -p /etc/systemd/journald.conf.d
cat << 'EOF' > /etc/systemd/journald.conf.d/60-cis_journald.conf
[Journal]
Storage=persistent
Compress=yes
ForwardToSyslog=no
EOF
systemctl restart systemd-journald.service

# 6.1.2.1.4 Ensure systemd-journal-remote.socket/service are not in use
systemctl stop systemd-journal-remote.socket systemd-journal-remote.service 2>/dev/null || true
systemctl mask systemd-journal-remote.socket systemd-journal-remote.service 2>/dev/null || true

echo "[6.2] Configuring auditd service, retention, and rules..."
apt-get install -y auditd audispd-plugins
systemctl unmask auditd.service
systemctl --now enable auditd.service

# 6.2.1.3 & 6.2.1.4 Enable audit=1 and audit_backlog_limit=8192 in GRUB
if [[ -f /etc/default/grub ]]; then
    for param in "audit=1" "audit_backlog_limit=8192"; do
        if ! grep -Pq "^\h*GRUB_CMDLINE_LINUX=.*\b${param%=*}\b" /etc/default/grub; then
            sed -ri "s/^(GRUB_CMDLINE_LINUX=\"[^\"]*)\"/\1 ${param}\"/" /etc/default/grub
        fi
    done
    update-grub
fi

# 6.2.2 Data retention in /etc/audit/auditd.conf
if [[ -f /etc/audit/auditd.conf ]]; then
    sed -ri 's/^\s*max_log_file\s*=.*/max_log_file = 32/' /etc/audit/auditd.conf
    sed -ri 's/^\s*max_log_file_action\s*=.*/max_log_file_action = keep_logs/' /etc/audit/auditd.conf
    sed -ri 's/^\s*space_left_action\s*=.*/space_left_action = email/' /etc/audit/auditd.conf
    sed -ri 's/^\s*admin_space_left_action\s*=.*/admin_space_left_action = single/' /etc/audit/auditd.conf
fi

# 6.2.3 Configure auditd rules
mkdir -p /etc/audit/rules.d
UID_MIN="$(awk '/^\s*UID_MIN/{print $2}' /etc/login.defs)"
UID_MIN="${UID_MIN:-1000}"

cat << EOF > /etc/audit/rules.d/60-cis.rules
## 6.2.3.1 sudoers changes
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d -p wa -k scope

## 6.2.3.2 actions as another user
-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation
-a always,exit -F arch=b32 -C euid!=uid -F auid!=unset -S execve -k user_emulation

## 6.2.3.3 sudo log file modifications
-w /var/log/sudo.log -p wa -k sudo_log_file

## 6.2.3.4 date and time modifications
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -k time-change
-w /etc/localtime -p wa -k time-change

## 6.2.3.5 network environment modifications
-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale
-a always,exit -F arch=b32 -S sethostname,setdomainname -k system-locale
-w /etc/issue -p wa -k system-locale
-w /etc/issue.net -p wa -k system-locale
-w /etc/hosts -p wa -k system-locale
-w /etc/networks -p wa -k system-locale
-w /etc/network/ -p wa -k system-locale
-w /etc/netplan/ -p wa -k system-locale

## 6.2.3.7 unsuccessful file access attempts
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=${UID_MIN} -F auid!=unset -k access
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=${UID_MIN} -F auid!=unset -k access
-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=${UID_MIN} -F auid!=unset -k access
-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=${UID_MIN} -F auid!=unset -k access

## 6.2.3.8 user/group modifications
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity

## 6.2.3.9 DAC permission modifications
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat,chown,fchown,fchownat,lchown,setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=${UID_MIN} -F auid!=unset -k perm_mod
-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat,chown,fchown,fchownat,lchown,setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=${UID_MIN} -F auid!=unset -k perm_mod

## 6.2.3.10 successful file system mounts
-a always,exit -F arch=b64 -S mount -F auid>=${UID_MIN} -F auid!=unset -k mounts
-a always,exit -F arch=b32 -S mount -F auid>=${UID_MIN} -F auid!=unset -k mounts

## 6.2.3.11 & 6.2.3.12 session and login/logout events
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock -p wa -k logins

## 6.2.3.13 file deletion events
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=${UID_MIN} -F auid!=unset -k delete
-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat -F auid>=${UID_MIN} -F auid!=unset -k delete

## 6.2.3.14 AppArmor MAC modifications
-w /etc/apparmor/ -p wa -k MAC-policy
-w /etc/apparmor.d/ -p wa -k MAC-policy

## 6.2.3.15 - 6.2.3.18 chcon, setfacl, chacl, usermod
-a always,exit -F path=/usr/bin/chcon -F perm=x -F auid>=${UID_MIN} -F auid!=unset -k perm_chng
-a always,exit -F path=/usr/bin/setfacl -F perm=x -F auid>=${UID_MIN} -F auid!=unset -k perm_chng
-a always,exit -F path=/usr/bin/chacl -F perm=x -F auid>=${UID_MIN} -F auid!=unset -k perm_chng
-a always,exit -F path=/usr/sbin/usermod -F perm=x -F auid>=${UID_MIN} -F auid!=unset -k usermod

## 6.2.3.19 kernel module loading and unloading
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module,create_module,query_module -F auid>=${UID_MIN} -F auid!=unset -k kernel_modules
-a always,exit -F path=/usr/bin/kmod -F perm=x -F auid>=${UID_MIN} -F auid!=unset -k kernel_modules

## 6.2.3.20 Make audit configuration immutable
-e 2
EOF

augenrules --load 2>/dev/null || true

# 6.2.4 Configure auditd file and tool permissions
[[ -d /var/log/audit ]] && chmod g-w,o-rwx /var/log/audit && find /var/log/audit -type f -exec chmod u-x,g-wx,o-rwx {} +
find /etc/audit/ -type f \( -name '*.conf' -o -name '*.rules' \) -exec chown root:root {} + -exec chmod u-x,g-wx,o-rwx {} +
for tool in /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules; do
    [[ -f "$tool" ]] && chown root:root "$tool" && chmod 0755 "$tool"
done

echo "[6.3] Installing AIDE for filesystem integrity checking..."
DEBIAN_FRONTEND=noninteractive apt-get install -y aide aide-common
# Note: Initial database creation (`aideinit -y -f`) can take several minutes; run manually or enable daily timer.

echo "[7.1] Securing system file permissions..."
for f in /etc/passwd /etc/passwd- /etc/group /etc/group- /etc/shells; do
    [[ -e "$f" ]] && chown root:root "$f" && chmod u-x,go-wx "$f"
done

grep -Pq '^shadow:' /etc/group && SHADOW_GRP="shadow" || SHADOW_GRP="root"
for f in /etc/shadow /etc/shadow- /etc/gshadow /etc/gshadow-; do
    [[ -e "$f" ]] && chown root:"$SHADOW_GRP" "$f" && chmod u-x,g-wx,o-rwx "$f"
done

if [[ -e /etc/security/opasswd ]]; then
    chown root:root /etc/security/opasswd
    chmod u-x,go-rwx /etc/security/opasswd
fi

