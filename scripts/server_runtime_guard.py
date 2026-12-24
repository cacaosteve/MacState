"""Refuse to invent local server credentials for an existing database volume."""
import json
import os
import subprocess


def require_safe_runtime_initialization(runtime_path, project_name, runner=subprocess.run):
    """Only permit credential bootstrap when the named Compose project is absent."""
    if os.path.lexists(runtime_path):
        return
    commands = [
        ['docker', 'compose', 'ls', '--all', '--format', 'json'],
        ['docker', 'volume', 'ls', '--filter', f'label=com.docker.compose.project={project_name}',
         '--format', '{{.Name}}'],
    ]
    try:
        project_result = runner(commands[0], check=True, capture_output=True, text=True, timeout=15)
        projects = json.loads(project_result.stdout)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        raise RuntimeError(
            'Cannot safely initialize local server credentials because Docker Compose projects '
            'could not be inspected. Start Docker or OrbStack, or restore .local/runtime.json '
            'and .local/postgres.env from a protected backup.'
        ) from error
    if not isinstance(projects, list) or any(not isinstance(item, dict) or not isinstance(item.get('Name'), str)
                                             for item in projects):
        raise RuntimeError('Docker Compose returned an invalid project list; refusing to initialize credentials.')
    if any(item['Name'] == project_name for item in projects):
        raise RuntimeError(
            f'Local server credentials are missing, but the persistent Compose project {project_name!r} exists. '
            'Refusing to generate replacement database or administrator credentials. Restore '
            '.local/runtime.json and .local/postgres.env from a protected backup; '
            'do not remove the database volume to bypass this check.'
        )
    try:
        volume_result = runner(commands[1], check=True, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(
            'Cannot safely initialize local server credentials because Docker Compose volumes '
            'could not be inspected. Start Docker or OrbStack, or restore .local/runtime.json '
            'and .local/postgres.env from a protected backup.'
        ) from error
    volumes = [name for name in volume_result.stdout.splitlines() if name.strip()]
    if volumes:
        raise RuntimeError(
            f'Local server credentials are missing, but persistent Compose volume(s) for {project_name!r} exist. '
            'Refusing to generate replacement database or administrator credentials. Restore '
            '.local/runtime.json and .local/postgres.env from a protected backup; '
            'do not remove the database volume to bypass this check.'
        )
