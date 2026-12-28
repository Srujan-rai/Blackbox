#!/usr/bin/env bash
# Inspect the packages scripts/package.sh built: every expected path is
# present with the right mode, the config is a conffile, the unit runs
# /usr/bin/blackboxd, nothing enables the service, and the extracted binaries
# run. Needs dpkg-deb; the .rpm checks need rpm (set REQUIRE_RPM=1 to fail
# instead of skipping when it is missing). No root, installs nothing.
#   scripts/ci/check-packages.sh [DIR]     # default target/package
set -euo pipefail

dir="${1:-target/package}"
shopt -s nullglob
debs=("$dir"/*.deb)
rpms=("$dir"/*.rpm)
if [[ ${#debs[@]} -ne 1 || ${#rpms[@]} -ne 1 ]]; then
    echo "check-packages: want exactly one .deb and one .rpm in $dir" >&2
    exit 1
fi
deb="${debs[0]}"
rpm_file="${rpms[0]}"

# mode path, one per line: the files both packages must ship.
expected="\
-rwxr-xr-x /usr/bin/blackbox
-rwxr-xr-x /usr/bin/blackboxd
-rw-r--r-- /usr/lib/blackbox/blackbox-bpf.o
-rw-r--r-- /usr/lib/systemd/system/blackboxd.service
-rw-r--r-- /usr/lib/sysusers.d/blackbox.conf
-rw-r--r-- /etc/blackbox/config.toml
-rw-r--r-- /usr/share/doc/blackbox/examples/blackbox.sysctl.conf
-rw-r--r-- /usr/share/doc/blackbox/examples/blackboxd-root.conf"

fail=0
check_listing() { # name listing(mode path per line)
    local name="$1" listing="$2" line
    while IFS= read -r line; do
        if ! grep -qxF -- "$line" <<<"$listing"; then
            echo "check-packages: $name lacks '$line'" >&2
            fail=1
        fi
    done <<<"$expected"
    # The sysctl snippet must never be auto-applied.
    if grep -q ' /etc/sysctl.d/\| /usr/lib/sysctl.d/' <<<"$listing"; then
        echo "check-packages: $name installs a sysctl.d file" >&2
        fail=1
    fi
}
check_scripts() { # name scripts-text
    # Installing must not enable or start the service; stopping on removal
    # (`disable --now`) is fine. Comments are ignored.
    local code
    code="$(sed 's/#.*//' <<<"$2" | grep -v 'disable --now' || true)"
    if grep -Eq 'systemctl.*[[:space:]](enable|start|restart|try-restart|reenable|preset)([[:space:]]|$)' <<<"$code"; then
        echo "check-packages: $1 scriptlets enable or start the service" >&2
        fail=1
    fi
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

echo "== $deb"
dpkg-deb --info "$deb"
deb_list="$(dpkg-deb -c "$deb")"
echo "$deb_list"
check_listing deb "$(awk '{ p = $6; sub(/^\./, "", p); print $1 " " p }' <<<"$deb_list")"
dpkg-deb -e "$deb" "$work/control"
if ! grep -qxF /etc/blackbox/config.toml "$work/control/conffiles"; then
    echo "check-packages: deb does not mark /etc/blackbox/config.toml as a conffile" >&2
    fail=1
fi
check_scripts deb "$(cat "$work/control/postinst" "$work/control/prerm" "$work/control/postrm")"
dpkg-deb -x "$deb" "$work/root"
if ! grep -q '^ExecStart=/usr/bin/blackboxd ' "$work/root/usr/lib/systemd/system/blackboxd.service"; then
    echo "check-packages: packaged unit does not run /usr/bin/blackboxd" >&2
    fail=1
fi
"$work/root/usr/bin/blackbox" --version
"$work/root/usr/bin/blackboxd" --help >/dev/null
echo "deb binaries run"

echo "== $rpm_file"
if command -v rpm >/dev/null 2>&1; then
    rpm -qip "$rpm_file"
    rpm_list="$(rpm -qp --qf '[%{FILEMODES:perms} %{FILENAMES}\n]' "$rpm_file")"
    echo "$rpm_list"
    check_listing rpm "$rpm_list"
    if ! grep -qxF /etc/blackbox/config.toml <<<"$(rpm -qcp "$rpm_file")"; then
        echo "check-packages: rpm does not mark /etc/blackbox/config.toml as config" >&2
        fail=1
    fi
    rpm_flags="$(rpm -qp --qf '[%{FILEFLAGS:fflags} %{FILENAMES}\n]' "$rpm_file")"
    if ! grep -qxF 'cn /etc/blackbox/config.toml' <<<"$rpm_flags"; then
        echo "check-packages: rpm config is not %config(noreplace)" >&2
        fail=1
    fi
    scripts="$(rpm -qp --scripts "$rpm_file")"
    echo "$scripts"
    check_scripts rpm "$scripts"
elif [[ "${REQUIRE_RPM:-0}" == 1 ]]; then
    echo "check-packages: rpm not installed" >&2
    exit 1
else
    echo "check-packages: rpm not installed, skipping the .rpm checks" >&2
fi

if [[ $fail -ne 0 ]]; then
    exit 1
fi
echo "OK: packages carry the expected files"
