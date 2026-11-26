"""Create a read-only VirtualBox VISO from the current Windows package; never attach it automatically."""
import argparse
from pathlib import Path, PurePosixPath
import shlex
import tomllib
import uuid
from zipfile import ZipFile

parser = argparse.ArgumentParser()
parser.add_argument('--vm-uuid', type=uuid.UUID, required=True)
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
version = tomllib.loads((root / 'Cargo.toml').read_text())['workspace']['package']['version']
package = root / 'dist' / f'Ketamin-Project-{version}-windows-x64.zip'
staging = root / '.dev' / ('lab-' + uuid.uuid4().hex)
staging.mkdir(parents=True)
with ZipFile(package) as archive:
    for member in archive.infolist():
        name = PurePosixPath(member.filename)
        if name.is_absolute() or '..' in name.parts or '\\' in member.filename or ':' in member.filename or name.parts[0] != 'Ketamin-Project':
            raise SystemExit('Caminho inesperado no pacote; extracao recusada.')
    archive.extractall(staging)
# One ordered entry point: read-only checks first, then the supervised service cycle.
# Written in ASCII so the console codepage inside the guest cannot mangle it.
(staging / 'Roteiro-VM.cmd').write_text(
    '@echo off\nsetlocal\ntitle Ketamin Project - Roteiro de VM\n'
    'echo SOMENTE DENTRO DA VM DESCARTavel, como administrador.\n'
    'set "EXE=%~dp0Ketamin-Project\\ketamin-project.exe"\n'
    f'set "LOG=%LOCALAPPDATA%\\KetaminProject\\Lab\\roteiro-{uuid.uuid4().hex}"\n'
    'if not exist "%LOG%" mkdir "%LOG%"\n'
    'echo.\n'
    'echo === ETAPA 1/2: consultas somente leitura; nada e alterado ===\n'
    '"%EXE%" --version\n'
    'echo.\n'
    '"%EXE%" --wfp-check > "%LOG%\\wfp-check.json"\n'
    'type "%LOG%\\wfp-check.json"\n'
    'echo.\n'
    '"%EXE%" --wfp-enum > "%LOG%\\wfp-enum.json"\n'
    'type "%LOG%\\wfp-enum.json"\n'
    'echo.\n'
    'echo === INVENTARIO LOCAL SOMENTE LEITURA ===\n'
    'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Ketamin-Project\\scripts\\Inspect-State.ps1" -Json > "%LOG%\\inventory.json"\n'
    'if errorlevel 1 exit /b 1\n'
    'type "%LOG%\\inventory.json"\n'
    'echo.\n'
    'echo === ETAPA 2/2: ciclo do servico: instalar, consultar, parar, remover ===\n'
    f'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Ketamin-Project\\scripts\\Service.ps1" -ExpectedVmUuid {args.vm_uuid} -SnapshotConfirmed\n'
    'if errorlevel 1 (echo PRE-FLIGHT RECUSADO: estado antigo, inventario incompleto ou instalacao presente. Nao aplique; preserve o inventario e restaure o snapshot se necessario.& exit /b 1)\n'
    'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Ketamin-Project\\scripts\\Validate-VM.ps1"\n'
    'if errorlevel 1 exit /b 1\n'
    'echo.\n'
    'choice /C SN /N /M "Snapshot criado, diff revisado e ETAPA 1 conferida? Aplicar o ciclo do servico [S/N]: "\n'
    'if errorlevel 2 goto fim\n'
    f'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Ketamin-Project\\scripts\\Validate-VM.ps1" -ExpectedVmUuid {args.vm_uuid} -SnapshotConfirmed -Apply\n'
    ':fim\n'
    'echo.\n'
    'echo TRAZER DE VOLTA: todo o texto acima, o conteudo de %LOG%, e o validation.json cujo caminho foi impresso.\n'
    'pause\n', encoding='ascii')
(staging / 'LEIA-ME.txt').write_text(
    'KETAMIN PROJECT - LABORATORIO\n\n'
    '1. Garanta um snapshot da VM antes do teste.\n'
    '2. Dentro da VM, clique com o botao direito em Roteiro-VM.cmd e execute como administrador.\n'
    '3. ETAPA 1 consulta versao, BFE, objetos WFP e inventario local; nao altera a rede.\n'
    '4. O pre-flight da instalacao deve passar sem servico/diretorio antigo e mostra o diff. Se recusar, pare; nao confirme Apply.\n'
    '5. Confirme S somente com snapshot offline valido e inventario/diff revisados. O ciclo instala, consulta, para e remove.\n'
    '6. O caminho do validation.json aparece ao final; JSON de WFP/inventario ficam na pasta impressa no console.\n'
    '7. Se falhar ou cleanup=false, preserve os arquivos e restaure o snapshot.\n\n'
    'Para ver o painel sem elevacao, abra Ketamin-Project\\Iniciar.cmd.\n'
    'Use /marca para a faixa visual; nao abre Firefox/Tor nem ativa protecao.\n', encoding='ascii')
viso = staging.parent / (staging.name + '.viso')
specs = [f'--iprt-iso-maker-file-marker-bourne-sh={uuid.uuid4()}', '--volume-id=KETAMIN_LAB', '--joliet']
for child in sorted(staging.iterdir()):
    specs.append(shlex.quote('/' + child.name + '=' + child.as_posix()))
viso.write_text('\n'.join(specs) + '\n', encoding='utf-8')
print(viso)
