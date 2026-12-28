# Historical scheduler traces

These files are unedited manual dumps from a disposable Linux
6.1.0-47-cloud-amd64 VM. Each capture used the corresponding CLI, daemon
and BPF object together. The daemon retained at most 48 switches and
up to 30 seconds of history. The guest ran `blackbox status`, a short BusyBox sleep and
`blackbox dump -o /tmp/vN.json` with BPF attached. The older collectors
recorded their own sleeps, so their 48 switches cover very little time.

| Fixture | Source | SHA-256 of the x86_64 Linux GNU release tarball |
|---|---|---|
| v1.json | Source revision `95f495e468f6b18c166af32d23b3061f9689c17a` | No published schema v1 release. Built the last revision before schema v2. |
| v2.json | v0.2.3 | `6002cf3c93abd218682bb44f8c30938f85979683e788c74fe3e5e9a72cc89d0b` |
| v3.json | v0.3.0 | `e5ad72c0561376aeea225bdcbe323bb4d32b989508cf908c0cefb573b442bee4` |

`features.json`, `process.json`, `cgroup.json` and `threads.json` are
synthetic: small valid dumps with every optional source, process scope
(schema 4), cgroup scope (schema 5) and a thread filter. With the historical
files they give `frozen.rs` every field path a dump can carry; the lists it
checks are `dump-keys.txt` and `config-keys.txt`.

Keep these files fixed when updating the reader. Run
`cargo test -p blackbox --test golden` to exercise both CLI report formats.
