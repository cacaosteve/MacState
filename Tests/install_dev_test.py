#!/usr/bin/env python3
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
script = root / 'scripts/install-dev.sh'
with tempfile.TemporaryDirectory(prefix='macstate-install-dev-test-') as temporary:
    fixture = Path(temporary)
    scripts = fixture / 'scripts'; scripts.mkdir()
    tools = fixture / 'tools'; tools.mkdir()
    shutil.copyfile(script, scripts / 'install-dev.sh')
    (scripts / 'build.sh').write_text('#!/bin/bash\nprintf "build\\n" >> "$TRACE"\n')
    (scripts / 'build.sh').chmod(0o755)
    (scripts / 'install.sh').write_text('#!/bin/bash\nprintf "install:%s\\n" "$MACSTATE_PREPARED_INSTALL" >> "$TRACE"\n')
    (scripts / 'install.sh').chmod(0o755)
    (fixture / 'prepare.py').write_text('')
    (tools / 'python3').write_text('#!/bin/bash\nprintf "prepare\\n" >> "$TRACE"\n')
    (tools / 'python3').chmod(0o755)
    (tools / 'sudo').write_text('#!/bin/bash\n[[ "$1" == "--" && "$2" == "/usr/bin/env" && "$3" == "MACSTATE_PREPARED_INSTALL=1" && "$4" == "./scripts/install.sh" ]] || exit 91\nprintf "sudo\\n" >> "$TRACE"\n"$2" "$3" "$4"\n')
    (tools / 'sudo').chmod(0o755)
    trace = fixture / 'trace'
    result = subprocess.run(['/bin/bash', str(scripts / 'install-dev.sh')], cwd=fixture,
                            env=dict(os.environ, PATH=str(tools) + ':' + os.environ['PATH'], TRACE=str(trace)),
                            check=True, capture_output=True, text=True)
    assert trace.read_text().splitlines() == ['build', 'prepare', 'sudo', 'install:1']
    assert 'completed' in result.stdout
print('PASS: install-dev builds and prepares as the user before escalating only the transactional install')
