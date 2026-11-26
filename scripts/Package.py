"""Package a built binary and export the resolved dependency inventory."""
import hashlib
import argparse
import json
from pathlib import Path
import subprocess
import tomllib
from zipfile import ZipFile, ZIP_DEFLATED

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description="Package a verified Ketamin Project build")
parser.add_argument("--target", choices=("x86_64-pc-windows-gnu", "x86_64-pc-windows-msvc"), help="Cargo target used for the release build")
args = parser.parse_args()
version = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"]["version"]
compiler = subprocess.check_output(["rustc", "-vV"], cwd=root, text=True)
host = next(line.removeprefix("host: ") for line in compiler.splitlines() if line.startswith("host: "))
target = args.target or host
if not target.startswith("x86_64-pc-windows-"):
    raise SystemExit("O pacote windows-x64 exige um build Windows x64.")
build_dir = root / "target" / target / "release" if args.target else root / "target/release"
binary = build_dir / "ketamin-project.exe"
if not binary.is_file():
    raise SystemExit("Compile a versao release antes de empacotar.")
if subprocess.check_output([str(binary), "--version"], text=True).strip() != f"Ketamin Project {version}":
    raise SystemExit("O executavel nao corresponde a versao do projeto. Recompile antes de empacotar.")
metadata = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--offline", "--filter-platform", target, "--format-version", "1"], cwd=root))
checksums = {(p["name"], p["version"]): p.get("checksum") for p in tomllib.loads((root / "Cargo.lock").read_text())["package"]}
components = []
notices = []
for package in metadata["packages"]:
    component = {"type": "library", "name": package["name"], "version": package["version"], "bom-ref": package["id"]}
    if package.get("source"):
        component["purl"] = f"pkg:cargo/{package['name']}@{package['version']}"
    else:
        component["bom-ref"] = f"ketamin:{package['name']}@{package['version']}"
    if package.get("license"):
        component["licenses"] = [{"expression": package["license"]}]
    checksum = checksums.get((package["name"], package["version"]))
    if checksum:
        component["hashes"] = [{"alg": "SHA-256", "content": checksum}]
    components.append(component)
    if package.get("source"):
        notices.append(f"{package['name']} {package['version']} | {package.get('license')}")
        folder = Path(package["manifest_path"]).parent
        for path in sorted(folder.iterdir()):
            if path.is_file() and path.name.upper().startswith(("LICENSE", "COPYING", "NOTICE")):
                notices.append(path.read_text(encoding="utf-8", errors="replace"))
dist = root / "dist"
dist.mkdir(exist_ok=True)
bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components}
(dist / "sbom.cdx.json").write_text(json.dumps(bom, indent=2), encoding="utf-8")
(dist / "THIRD_PARTY_LICENSES.txt").write_text("\n\n".join(notices), encoding="utf-8")
files = []
for folder in ("crates", "profiles", "scripts", "docs", "tools", ".github"):
    files.extend(p for p in (root / folder).rglob("*") if p.is_file() and not any(part.startswith("test-fixture-") or part == "__pycache__" for part in p.parts))
files.extend(p for p in root.iterdir() if p.is_file() and p.name != "HANDOFF.md" and p.suffix in (".md", ".toml", ".lock", ".cmd"))
files.extend(root / name for name in ("LICENSE", ".gitignore", ".gitattributes", ".editorconfig"))
for kind in ("source", "windows-x64"):
    output = dist / f"Ketamin-Project-{version}-{kind}.zip"
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        for path in sorted(set(files)):
            archive.write(path, "Ketamin-Project/" + path.relative_to(root).as_posix())
        for name in ("sbom.cdx.json", "THIRD_PARTY_LICENSES.txt"):
            archive.write(dist / name, "Ketamin-Project/" + name)
        if kind == "windows-x64":
            archive.write(binary, "Ketamin-Project/ketamin-project.exe")
    with ZipFile(output) as archive:
        assert archive.testzip() is None
    print(output.name, output.stat().st_size)
lines = [
    f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}"
    for kind in ("source", "windows-x64")
    for path in [dist / f"Ketamin-Project-{version}-{kind}.zip"]
]
(dist / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="ascii")
