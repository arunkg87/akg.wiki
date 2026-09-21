A Collection of Forensic Scripts to Inspect a Mobile Device

#!/usr/bin/env python3
"""
android_ioc_check.py — pull IOCs from public GitHub repos and match them against
the Android device currently attached to this laptop over ADB.

IOC sources (all fetched and cached automatically):
  Echap stalkerware-indicators  https://github.com/AssoEchap/stalkerware-indicators
      Commercial stalkerware and watchware, in a YAML schema: package names,
      signing-cert SHA-1s, cert org/CN patterns, C2 domains.
  MVT indicators index          https://github.com/mvt-project/mvt-indicators
      An index pointing at ~19 STIX2 bundles covering mercenary spyware
      (Pegasus, Predator, RCS Lab, Candiru, Operation Triangulation, ...),
      hosted across mvt-indicators and AmnestyTech/investigations. Supplies
      app ids, process names, domains, URLs and file SHA-256 hashes.

--ioc takes any of: an Echap YAML file, an MVT indicators.yaml index, or a bare
.stix2 bundle. The format is sniffed from the content, so you can mix them and
point at local files as well as URLs.

Checks performed:
  fast (default) : installed package names vs IOC app ids and process names
  --deep         : also pull each non-system APK and check
                     - SHA-256 of the APK against IOC file hashes
                     - signing certificate SHA-1 / org / CN against IOC certs
                     - every decompressed file inside the APK against IOC
                       C2, distribution and URL domains

Requires: adb on PATH, PyYAML. Optional: apksigner (from Android build-tools) or
the `cryptography` module for --deep certificate checks.

Run this only against a device you own or are authorised to examine.
"""

import argparse
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from urllib.parse import urlparse
from pathlib import Path

GITHUB_RAW = "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"

DEFAULT_SOURCES = [
    # Echap: commercial stalkerware and watchware (YAML schema)
    "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml",
    "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/watchware.yaml",
    # MVT: index of mercenary-spyware STIX2 bundles (Pegasus, Predator, RCS Lab, ...)
    "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml",
]

# MVT emits single-comparison STIX2 patterns, e.g. [app:id='com.foo'].
STIX_PATTERN_RE = re.compile(r"([\w\-.:']+?)\s*=\s*'([^']*)'")

CACHE_TTL = 60 * 60 * 12  # re-download IOCs after 12h
DOMAIN_RE = re.compile(rb"[a-zA-Z0-9][a-zA-Z0-9._-]{3,190}\.[a-zA-Z]{2,24}")

CHUNK = 4 * 1024 * 1024
MEMBER_MAX_BYTES = 256 * 1024 * 1024   # per ZIP member, guards decompression bombs
NESTED_MAX_BYTES = 64 * 1024 * 1024    # max compressed size of a nested archive
APK_MAX_BYTES = 512 * 1024 * 1024      # raw-bytes fallback ceiling

SYSTEM_PREFIXES = ("/system/", "/product/", "/vendor/", "/apex/", "/system_ext/")


# --------------------------------------------------------------------------- #
# IOC loading
# --------------------------------------------------------------------------- #

def fetch(url: str, cache_dir: Path, offline: bool, quiet: bool = False) -> bytes:
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached = cache_dir / (hashlib.sha256(url.encode()).hexdigest()[:16] + ".yaml")

    if cached.exists():
        age = time.time() - cached.stat().st_mtime
        if offline or age < CACHE_TTL:
            return cached.read_bytes()

    if offline:
        raise SystemExit(f"[!] --offline set but no cached copy of {url}")

    if not quiet:
        print(f"[*] fetching {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "android-ioc-check/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()
    except Exception as e:
        if cached.exists():
            print(f"[!] download failed ({e}); using cached copy")
            return cached.read_bytes()
        raise SystemExit(f"[!] could not fetch {url}: {e}")
    cached.write_bytes(data)
    return data


def new_index() -> dict:
    return {"packages": {}, "certs": {}, "orgs": {}, "cn_res": [],
            "domains": {}, "processes": {}, "sha256": {},
            "entries": [], "collections": []}


def parse_echap(doc, idx: dict, source: str) -> int:
    """Echap stalkerware-indicators YAML: a list of malware families."""
    n = 0
    for e in doc or []:
        if not isinstance(e, dict):
            continue
        e.setdefault("_source", source)
        idx["entries"].append(e)
        name = e.get("name", "unknown")
        n += 1
        for p in e.get("packages") or []:
            idx["packages"][p.strip()] = name
        for c in e.get("certificates") or []:
            idx["certs"][c.strip().upper().replace(":", "")] = name
        for o in e.get("certificate_organizations") or []:
            idx["orgs"][o.strip().lower()] = name
        for r in e.get("certificate_cname_re") or []:
            try:
                idx["cn_res"].append((re.compile(r), name))
            except re.error:
                pass
        c2 = e.get("c2") or {}
        for d in (c2.get("domains") or []) + (e.get("distribution") or []):
            d = str(d).strip().lower()
            if "." in d and "/" not in d:
                idx["domains"][d] = name
    return n


def parse_stix2(data: bytes, idx: dict, family: str, source: str) -> int:
    """MVT-flavoured STIX2 bundle.

    MVT only emits single-comparison patterns like [app:id='com.foo'], so a
    regex over the pattern string is sufficient; no STIX library needed.
    Types that map onto something we can observe over ADB are kept, the rest
    (email-addr, configuration-profile, ios file paths) are ignored.
    """
    try:
        bundle = json.loads(data)
    except Exception:
        return 0

    # Prefer the bundle's own malware name if it has one.
    for obj in bundle.get("objects", []):
        if obj.get("type") == "malware" and obj.get("name"):
            family = obj["name"]
            break

    n = 0
    for obj in bundle.get("objects", []):
        if obj.get("type") != "indicator":
            continue
        for raw_key, val in STIX_PATTERN_RE.findall(obj.get("pattern", "")):
            key = raw_key.lower().replace("'", "").replace('"', "")
            val = val.strip()
            if not val:
                continue
            if key == "app:id":
                idx["packages"].setdefault(val, family)
            elif key == "process:name":
                idx["processes"].setdefault(val, family)
            elif key == "domain-name:value":
                idx["domains"].setdefault(val.lower().strip("."), family)
            elif key == "url:value":
                host = urlparse(val).hostname
                if host:
                    idx["domains"].setdefault(host.lower(), family)
            elif "sha256" in key.replace("-", ""):
                idx["sha256"].setdefault(val.lower(), family)
            else:
                continue
            n += 1

    if n:
        idx["collections"].append({"name": family, "source": source, "count": n})
    return n


def parse_mvt_index(doc, idx: dict, cache_dir: Path, offline: bool) -> int:
    """mvt-indicators/indicators.yaml -- an index pointing at STIX2 bundles.

    Each entry carries github owner/repo/branch/path, which resolves to a raw
    URL. Bundles live in several repos (mvt-indicators, AmnestyTech), so this
    pulls from all of them. One HTTP request per entry on first run; cached
    afterwards.
    """
    total = 0
    entries = doc.get("indicators") or []
    print(f"[*] MVT index lists {len(entries)} indicator collections")
    for e in entries:
        if not isinstance(e, dict):
            continue
        name = e.get("name", "unknown")
        gh = e.get("github") or {}
        if gh.get("owner") and gh.get("repo") and gh.get("path"):
            url = GITHUB_RAW.format(owner=gh["owner"], repo=gh["repo"],
                                    branch=gh.get("branch", "main"), path=gh["path"])
        elif e.get("download_url"):
            url = e["download_url"]
        else:
            continue
        try:
            total += parse_stix2(fetch(url, cache_dir, offline, quiet=True), idx, name, url)
        except SystemExit:
            raise
        except Exception as exc:
            print(f"[!] skipping {name}: {exc}")
    return total


def load_iocs(urls, cache_dir: Path, offline: bool) -> dict:
    """Load IOCs from any mix of Echap YAML, MVT index YAML and STIX2 bundles.

    The format is sniffed from the content, so --ioc takes any of the three
    without the caller having to say which it is.
    """
    try:
        import yaml
    except ImportError:
        raise SystemExit("[!] PyYAML required:  pip install pyyaml")

    idx = new_index()

    for u in urls:
        raw = Path(u).read_bytes() if Path(u).exists() else fetch(u, cache_dir, offline)

        stripped = raw.lstrip()
        if stripped[:1] in (b"{", b"["):
            try:
                probe = json.loads(raw)
            except Exception:
                probe = None
            if isinstance(probe, dict) and "objects" in probe:
                parse_stix2(raw, idx, Path(u).stem or "unknown", u)
                continue

        try:
            doc = yaml.safe_load(raw)
        except Exception as exc:
            print(f"[!] could not parse {u}: {exc}")
            continue

        if isinstance(doc, dict) and "indicators" in doc:
            parse_mvt_index(doc, idx, cache_dir, offline)
        elif isinstance(doc, list):
            parse_echap(doc, idx, u)
        else:
            print(f"[!] unrecognised IOC format at {u}, skipping")

    print(f"[*] indexed {len(idx['packages'])} packages, {len(idx['certs'])} certs, "
          f"{len(idx['domains'])} domains, {len(idx['sha256'])} file hashes, "
          f"{len(idx['processes'])} process names")
    if not any((idx["packages"], idx["domains"], idx["certs"], idx["sha256"])):
        raise SystemExit("[!] no usable indicators loaded -- check your --ioc sources")
    return idx


# --------------------------------------------------------------------------- #
# ADB
# --------------------------------------------------------------------------- #

class Adb:
    def __init__(self, binary="adb", serial=None):
        self.binary = shutil.which(binary) or binary
        self.serial = serial

    def run(self, *args, timeout=180, check=True):
        cmd = [self.binary]
        if self.serial:
            cmd += ["-s", self.serial]
        cmd += list(args)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if check and p.returncode != 0:
            raise RuntimeError(f"adb {' '.join(args)} failed: {p.stderr.strip()}")
        return p.stdout

    def shell(self, cmd, **kw):
        return self.run("shell", cmd, **kw)


def pick_device(adb: Adb):
    out = adb.run("devices", check=False)
    devices = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            devices.append((parts[0], parts[1]))
    online = [d for d in devices if d[1] == "device"]
    if not online:
        unauth = [d for d in devices if d[1] == "unauthorized"]
        if unauth:
            raise SystemExit("[!] device is unauthorized — accept the USB debugging "
                             "prompt on the phone screen and rerun")
        raise SystemExit("[!] no device found. Enable USB debugging and check `adb devices`.")
    if len(online) > 1 and not adb.serial:
        raise SystemExit("[!] multiple devices attached; pick one with -s <serial>:\n  "
                         + "\n  ".join(s for s, _ in online))
    if not adb.serial:
        adb.serial = online[0][0]
    return adb.serial


def device_info(adb: Adb) -> dict:
    props = {
        "model": "ro.product.model",
        "manufacturer": "ro.product.manufacturer",
        "android_version": "ro.build.version.release",
        "sdk": "ro.build.version.sdk",
        "security_patch": "ro.build.version.security_patch",
        "build": "ro.build.display.id",
    }
    info = {"serial": adb.serial}
    for k, prop in props.items():
        try:
            info[k] = adb.shell(f"getprop {prop}", check=False).strip()
        except Exception:
            info[k] = ""
    return info


def list_packages(adb: Adb, include_uninstalled=False) -> dict:
    """Return {package_name: {"apk": path, "installer": str, "uninstalled": bool}}"""
    pkgs = {}

    flags = "-f -u" if include_uninstalled else "-f"
    for line in adb.shell(f"pm list packages {flags}").splitlines():
        line = line.strip()
        if not line.startswith("package:"):
            continue
        body = line[len("package:"):]
        if "=" not in body:
            continue
        apk, name = body.rsplit("=", 1)
        pkgs[name.strip()] = {"apk": apk.strip(), "installer": None, "uninstalled": False}

    if include_uninstalled:
        installed = set()
        for line in adb.shell("pm list packages").splitlines():
            if line.startswith("package:"):
                installed.add(line[len("package:"):].strip())
        for name in pkgs:
            pkgs[name]["uninstalled"] = name not in installed

    for line in adb.shell("pm list packages -i", check=False).splitlines():
        line = line.strip()
        if not line.startswith("package:"):
            continue
        m = re.match(r"package:(\S+)\s+installer=(\S+)", line)
        if m and m.group(1) in pkgs:
            inst = m.group(2)
            pkgs[m.group(1)]["installer"] = None if inst == "null" else inst

    return pkgs


# --------------------------------------------------------------------------- #
# Deep checks
# --------------------------------------------------------------------------- #

def pull_apk(adb: Adb, remote: str, dest: Path) -> Path | None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        adb.run("pull", remote, str(dest), timeout=600)
    except Exception:
        return None
    return dest if dest.exists() else None


def apk_certs(apk: Path) -> list[dict]:
    """Return [{"sha1": ..., "dn": ...}] using apksigner if present, else PKCS#7."""
    apksigner = shutil.which("apksigner")
    if apksigner:
        p = subprocess.run([apksigner, "verify", "--print-certs", str(apk)],
                           capture_output=True, text=True, timeout=180)
        out = p.stdout
        sha1s = re.findall(r"certificate SHA-?1 digest:\s*([0-9a-fA-F]{40})", out)
        dns = re.findall(r"certificate DN:\s*(.+)", out)
        if sha1s:
            return [{"sha1": s.upper(), "dn": dns[i] if i < len(dns) else ""}
                    for i, s in enumerate(sha1s)]

    try:
        from cryptography.hazmat.primitives.serialization import pkcs7
        from cryptography.hazmat.primitives import hashes
    except ImportError:
        return []

    results = []
    try:
        with zipfile.ZipFile(apk) as z:
            for n in z.namelist():
                up = n.upper()
                if up.startswith("META-INF/") and up.endswith((".RSA", ".DSA", ".EC")):
                    for c in pkcs7.load_der_pkcs7_certificates(z.read(n)):
                        results.append({
                            "sha1": c.fingerprint(hashes.SHA1()).hex().upper(),
                            "dn": c.subject.rfc4514_string(),
                        })
    except Exception:
        pass
    return results


def _match_domain(candidate: str, ioc_domains: dict) -> str | None:
    """Return the IOC domain this candidate matches, or None.

    Exact match first, then suffixes at label boundaries, so an unlisted
    subdomain still matches its listed parent. These families rotate through
    hundreds of numbered hosts (protocol-a743.thetruthspy.com and friends) and
    the published list cannot enumerate them all. This is safe against
    cloud-provider false positives because the IOC set holds full hostnames --
    bare firebaseio.com / appspot.com / amazonaws.com are not in it.
    """
    if candidate in ioc_domains:
        return candidate
    parts = candidate.split(".")
    for i in range(1, len(parts) - 1):
        suffix = ".".join(parts[i:])
        if suffix in ioc_domains:
            return suffix
    return None


def _scan_stream(fh, ioc_domains: dict, hits: dict, where: str,
                 max_bytes: int = MEMBER_MAX_BYTES) -> None:
    """Read a binary stream in chunks, recording any IOC domain found in it.

    A 256-byte tail is carried into the next chunk so a domain straddling a
    chunk boundary is still matched; the overlap is deduplicated by `hits`.
    """
    tail = b""
    read = 0
    while read < max_bytes:
        chunk = fh.read(CHUNK)
        if not chunk:
            break
        read += len(chunk)
        for m in DOMAIN_RE.finditer(tail + chunk):
            cand = m.group(0).decode("ascii", "ignore").lower().strip(".")
            ioc = _match_domain(cand, ioc_domains)
            if ioc and ioc not in hits:
                hits[ioc] = {"family": ioc_domains[ioc], "where": where,
                             "observed": cand}
        tail = chunk[-256:]


def apk_domains(apk: Path, ioc_domains: dict) -> dict:
    """Scan an APK for IOC domains.

    An APK is a ZIP: classes.dex and the resource tables are DEFLATE-compressed
    inside it, so scanning the container bytes finds almost nothing. Each member
    is decompressed and scanned instead, and nested archives (droppers hiding a
    payload APK under assets/) are descended one level.

    Still defeated by string obfuscation and by domains assembled at runtime --
    this is a cheap signal, not a substitute for androguard or dynamic analysis.
    """
    hits = {}

    try:
        z = zipfile.ZipFile(apk)
    except Exception:
        # Not a valid ZIP (corrupt, or truncated pull) -- fall back to raw bytes.
        try:
            with apk.open("rb") as f:
                _scan_stream(f, ioc_domains, hits, apk.name, max_bytes=APK_MAX_BYTES)
        except Exception:
            pass
        return hits

    with z:
        for info in z.infolist():
            if info.is_dir():
                continue
            try:
                with z.open(info) as fh:
                    _scan_stream(fh, ioc_domains, hits, info.filename)
            except Exception:
                continue  # encrypted or corrupt member; keep going

            nested = info.filename.lower().endswith((".apk", ".jar", ".zip"))
            if nested and 0 < info.file_size <= NESTED_MAX_BYTES:
                try:
                    with zipfile.ZipFile(io.BytesIO(z.read(info))) as nz:
                        for ni in nz.infolist():
                            if ni.is_dir():
                                continue
                            with nz.open(ni) as nfh:
                                _scan_stream(nfh, ioc_domains, hits,
                                             f"{info.filename}!{ni.filename}")
                except Exception:
                    pass

    return hits


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-s", "--serial", help="device serial (see `adb devices`)")
    ap.add_argument("--adb", default="adb", help="path to adb binary")
    ap.add_argument("--ioc", action="append", metavar="URL_OR_FILE",
                    help="IOC source: Echap YAML, MVT indicators.yaml index, or a "
                         ".stix2 bundle. URL or local file. Repeatable. Defaults to both.")
    ap.add_argument("--deep", action="store_true",
                    help="pull user APKs and check signing certs + embedded C2 domains")
    ap.add_argument("--include-uninstalled", action="store_true",
                    help="also list packages uninstalled but with data retained")
    ap.add_argument("--cache-dir", default=str(Path.home() / ".cache" / "android-ioc-check"))
    ap.add_argument("--work-dir", default="./ioc-check-apks",
                    help="where pulled APKs are stored in --deep mode")
    ap.add_argument("--offline", action="store_true", help="use cached IOCs only")
    ap.add_argument("--json", metavar="PATH", help="write full findings to a JSON file")
    args = ap.parse_args()

    iocs = load_iocs(args.ioc or DEFAULT_SOURCES, Path(args.cache_dir), args.offline)

    adb = Adb(args.adb, args.serial)
    if not shutil.which(adb.binary) and not Path(adb.binary).exists():
        raise SystemExit("[!] adb not found on PATH. Install Android platform-tools.")
    pick_device(adb)

    info = device_info(adb)
    print(f"[*] device {info.get('manufacturer','')} {info.get('model','')} "
          f"(Android {info.get('android_version','?')}, patch {info.get('security_patch','?')}) "
          f"serial {info['serial']}")

    pkgs = list_packages(adb, args.include_uninstalled)
    print(f"[*] {len(pkgs)} packages on device")

    findings = []
    sideloaded = []

    # ---- pass 1: package names -------------------------------------------- #
    for name, meta in sorted(pkgs.items()):
        fam = iocs["packages"].get(name)
        if fam:
            findings.append({
                "package": name,
                "family": fam,
                "match": "package name",
                "apk": meta["apk"],
                "installer": meta["installer"],
                "uninstalled": meta["uninstalled"],
            })
        elif name in iocs["processes"]:
            # MVT ships some indicators as process names; on Android the default
            # process name is the package name, so this is worth checking.
            findings.append({
                "package": name,
                "family": iocs["processes"][name],
                "match": "process name",
                "apk": meta["apk"],
                "installer": meta["installer"],
                "uninstalled": meta["uninstalled"],
            })
        if meta["installer"] in (None, "com.android.shell") \
                and not meta["apk"].startswith(SYSTEM_PREFIXES):
            sideloaded.append(name)

    # ---- pass 2: certificates + embedded domains --------------------------- #
    if args.deep:
        work = Path(args.work_dir)
        targets = {n: m for n, m in pkgs.items()
                   if not m["apk"].startswith(SYSTEM_PREFIXES)}
        print(f"[*] deep check on {len(targets)} non-system packages "
              f"(pulling APKs to {work}) — this takes a while")

        for i, (name, meta) in enumerate(sorted(targets.items()), 1):
            print(f"\r    [{i}/{len(targets)}] {name[:60]:<60}", end="", flush=True)
            local = pull_apk(adb, meta["apk"], work / f"{name}.apk")
            if not local:
                continue

            digest = sha256_file(local)
            if digest in iocs["sha256"]:
                findings.append({
                    "package": name, "family": iocs["sha256"][digest],
                    "match": f"APK SHA-256 {digest}",
                    "apk": meta["apk"], "installer": meta["installer"],
                    "apk_sha256": digest,
                })

            for cert in apk_certs(local):
                fam = iocs["certs"].get(cert["sha1"])
                why = None
                if fam:
                    why = f"signing cert SHA-1 {cert['sha1']}"
                else:
                    dn = (cert.get("dn") or "")
                    org = re.search(r"\bO=([^,]+)", dn)
                    if org and org.group(1).strip().lower() in iocs["orgs"]:
                        fam = iocs["orgs"][org.group(1).strip().lower()]
                        why = f"signing cert organisation {org.group(1).strip()}"
                    else:
                        cn = re.search(r"\bCN=([^,]+)", dn)
                        if cn:
                            for rx, rfam in iocs["cn_res"]:
                                if rx.search(cn.group(1).strip()):
                                    fam, why = rfam, f"signing cert CN {cn.group(1).strip()}"
                                    break
                if fam:
                    findings.append({
                        "package": name, "family": fam, "match": why,
                        "apk": meta["apk"], "installer": meta["installer"],
                        "apk_sha256": digest,
                        "cert_sha1": cert["sha1"], "cert_dn": cert.get("dn", ""),
                    })

            dom_hits = apk_domains(local, iocs["domains"])
            if dom_hits:
                families = sorted({h["family"] for h in dom_hits.values()})
                shown = sorted(dom_hits)[:8]
                more = len(dom_hits) - len(shown)
                findings.append({
                    "package": name,
                    "family": ", ".join(families),
                    "match": "C2/distribution domains in APK: "
                             + ", ".join(f"{d} [{dom_hits[d]['where']}]" for d in shown)
                             + (f" (+{more} more)" if more else ""),
                    "apk": meta["apk"], "installer": meta["installer"],
                    "apk_sha256": digest,
                    "domains": {d: dom_hits[d] for d in sorted(dom_hits)},
                })
        print()

    # ---- report ------------------------------------------------------------ #
    print("\n" + "=" * 72)
    if findings:
        print(f"!! {len(findings)} IOC MATCH(ES)\n")
        for f in findings:
            print(f"  package : {f['package']}")
            print(f"  family  : {f['family']}")
            print(f"  matched : {f['match']}")
            print(f"  apk     : {f['apk']}")
            print(f"  installer: {f['installer'] or 'sideloaded / unknown'}")
            if f.get("uninstalled"):
                print("  note    : uninstalled but data retained")
            print()
    else:
        print("No IOC matches found.")
    print("=" * 72)

    if sideloaded:
        print(f"\n{len(sideloaded)} app(s) not installed from an app store "
              f"(worth eyeballing, not inherently bad):")
        for n in sorted(sideloaded):
            print(f"  - {n}")

    print("\nA clean result is not proof of a clean device: these lists cover known "
          "stalkerware/watchware only. ")

    if args.json:
        Path(args.json).write_text(json.dumps({
            "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "device": info,
            "sources": args.ioc or DEFAULT_SOURCES,
            "package_count": len(pkgs),
            "findings": findings,
            "sideloaded": sorted(sideloaded),
        }, indent=2))
        print(f"\n[*] JSON report written to {args.json}")

    return 1 if findings else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)

