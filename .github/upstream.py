"""Fail when crates.io has a release we have not reviewed.

RustCrypto often ships constant-time and zeroization fixes under a
"Security" heading in a CHANGELOG, with no advisory, so cargo audit never
reports them. Each entry below lists, per release line we care about, the
newest release whose CHANGELOG was read. After reading a new one, bump it.
"""

import json
import re
import sys
import urllib.request

REVIEWED = {
    "ml-kem": ["0.2.3", "0.3.4"],
    "ml-dsa": ["0.1.2"],
    "module-lattice": ["0.2.4"],
    "ctutils": ["0.4.8"],
    "cmov": ["0.5.4"],
    "sha3": ["0.10.9", "0.12.0"],
    "shake": ["0.1.0"],
    "keccak": ["0.1.6", "0.2.2"],
    "zeroize": ["1.9.2"],
    "getrandom": ["0.2.17", "0.4.3"],
    "rand_core": ["0.6.4", "0.10.1"],
}


def parse(version):
    return tuple(int(part) for part in version.split("+")[0].split("."))


def line(version):
    # Cargo treats 0.x.y releases as incompatible across minor versions.
    return version[:2] if version[0] == 0 else version[:1]


def index_url(name):
    name = name.lower()
    if len(name) <= 2:
        path = f"{len(name)}/{name}"
    elif len(name) == 3:
        path = f"3/{name[0]}/{name}"
    else:
        path = f"{name[:2]}/{name[2:4]}/{name}"
    return f"https://index.crates.io/{path}"


def releases(name):
    with urllib.request.urlopen(index_url(name), timeout=30) as response:
        entries = [json.loads(row) for row in response.read().decode().splitlines() if row]
    return [
        parse(entry["vers"])
        for entry in entries
        if not entry["yanked"] and "-" not in entry["vers"].split("+")[0]
    ]


def rust_is_current():
    # Release builds use the toolchain pinned in ci.yml, so a new stable
    # release is a decision to make, not one to take silently.
    with open(".github/workflows/ci.yml") as ci:
        pinned = re.search(r"toolchain: (\d+\.\d+\.\d+)", ci.read()).group(1)
    url = "https://static.rust-lang.org/dist/channel-rust-stable.toml"
    with urllib.request.urlopen(url, timeout=30) as response:
        manifest = response.read().decode()
    stable = re.search(r'\[pkg\.rustc\]\s*version = "(\d+\.\d+\.\d+)', manifest).group(1)
    if parse(stable) > parse(pinned):
        print(f"::error::Rust {stable} is out (ci.yml pins {pinned}): read its release notes, then bump the pin")
        return False
    print(f"rust: {pinned} is the current stable")
    return True


def main():
    unreviewed = 0 if rust_is_current() else 1
    for name, reviewed in REVIEWED.items():
        published = releases(name)
        reviewed = [parse(v) for v in reviewed]
        newer = sorted(
            v
            for v in published
            if any(line(v) == line(r) and v > r for r in reviewed) or v > max(reviewed)
        )
        for v in newer:
            unreviewed += 1
            version = ".".join(map(str, v))
            print(f"::error::{name} {version} is not reviewed: read its CHANGELOG, then update .github/upstream.py")
        if not newer:
            print(f"{name}: no unreviewed releases")
    return 1 if unreviewed else 0


if __name__ == "__main__":
    sys.exit(main())
