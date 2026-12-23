# Run by PortHound after a login. It only reads. It needs no root, and changes nothing.
LC_ALL=C; export LC_ALL; PATH=$PATH:/usr/sbin:/sbin
s() { echo "@@$1"; }
s os; cat /etc/os-release /usr/lib/os-release 2>/dev/null
s kernel; uname -r
s arch; uname -m
s uid; id -u
s deb; command -v dpkg-query >/dev/null && dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n' 2>/dev/null
s rpm; command -v rpm >/dev/null && [ ! -d /var/lib/dpkg/info ] && rpm -qa --qf '%{NAME}\t%|EPOCH?{%{EPOCH}}:{0}|:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n' 2>/dev/null
s apk; grep -E '^([PVo]:|$)' /lib/apk/db/installed 2>/dev/null
s sshd; if [ -r /etc/ssh/sshd_config ]; then echo "#readable"; sshd -T 2>/dev/null || cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null; fi
s uid0; awk -F: '$3 == 0 { print $1 }' /etc/passwd
s sysctl; for k in kernel/randomize_va_space kernel/kptr_restrict kernel/dmesg_restrict fs/protected_hardlinks fs/protected_symlinks fs/suid_dumpable net/ipv4/conf/all/accept_redirects net/ipv4/tcp_syncookies; do [ -r /proc/sys/$k ] && echo "$k $(cat /proc/sys/$k)"; done
s modes; for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/crontab /etc/ssh/sshd_config /var/run/docker.sock; do [ -e $f ] && stat -Lc '%a %U %G %n' $f 2>/dev/null; done
s cron; find /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly /etc/systemd/system -type f -perm -0002 2>/dev/null | head -20
s nopasswd; [ -r /etc/sudoers ] && echo "#readable" && cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -v '^ *#' | grep -c 'NOPASSWD.*ALL'
s listen; ss -Htln 2>/dev/null | awk '{ print $4 }'
s reboot; [ -e /var/run/reboot-required ] && echo yes
s end
