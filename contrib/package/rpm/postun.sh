# RPM %postun for the blackbox package. The blackbox user and the dumps in
# /var/lib/blackbox are kept: dumps may be evidence.
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
