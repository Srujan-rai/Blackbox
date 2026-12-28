# RPM %post for the blackbox package (runs under /bin/sh): create the service
# user and tell systemd about the unit. The service is NOT enabled or started;
# that is the administrator's call (`systemctl enable --now blackboxd`).
set -e
if command -v systemd-sysusers >/dev/null 2>&1; then
    systemd-sysusers /usr/lib/sysusers.d/blackbox.conf
elif ! getent passwd blackbox >/dev/null; then
    useradd --system --user-group --no-create-home \
        --home-dir /var/lib/blackbox --shell /sbin/nologin blackbox
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi
