"""Export the initial TUI frame as SVG without third-party Python packages."""
import html
import json
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
binary = root / "target/release/ketamin-project.exe"
frames = json.loads(subprocess.check_output([str(binary), "--preview-json"], text=True, encoding="utf-8"))
rows = frames[0]
width = 104 * 9 + 32
height = 32 * 19 + 62
elements = [
    f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
    '<rect width="100%" height="100%" fill="#11151b"/>',
    '<g font-family="Consolas, monospace" font-size="15" xml:space="preserve">',
]
for index, row in enumerate(rows):
    color = "#e6be78" if "INATIVA" in row or "BLOQUEADA" in row else "#d9dce3"
    elements.append(f'<text x="16" y="{31 + index * 19}" fill="{color}">{html.escape(row)}</text>')
elements.extend([
    f'<text x="16" y="{height - 18}" fill="#98a4b3">Prévia do painel | nenhuma sessão protegida</text>',
    '</g>',
    '</svg>',
])
assets = root / "docs/assets"
assets.mkdir(parents=True, exist_ok=True)
(assets / "terminal.svg").write_text("\n".join(elements) + "\n", encoding="utf-8")
print("Previa SVG exportada do renderer da TUI.")
