# RPM %preun for the blackbox package: on erase ($1 = 0, not an upgrade), stop
# and disable the service so no enablement symlink outlives the unit.
set -e
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl disable --now blackboxd.service || true
fi
