"""Small, reviewed launchd job constructors used by local MacState tooling."""


def policy_service_job(label: str, daemon: str, config: str, *, system: bool) -> dict:
    if not label or not daemon or not config:
        raise ValueError('A launchd label, daemon path, and config path are required')
    if type(system) is not bool:
        raise ValueError('System-domain selection must be a boolean')
    job = {
        'Label': label,
        'ProgramArguments': [daemon, '--config', config],
        'MachServices': {label: True},
        'RunAtLoad': True,
        'KeepAlive': True,
        'ThrottleInterval': 10,
    }
    if system:
        job.update(UserName='root', GroupName='wheel')
    return job


def persistent_user_agent(label: str, program_arguments: list[str], throttle_seconds: int = 10) -> dict:
    if not label or not program_arguments or not all(isinstance(value, str) and value for value in program_arguments):
        raise ValueError('A launchd label and nonempty program arguments are required')
    if type(throttle_seconds) is not int or not 1 <= throttle_seconds <= 3600:
        raise ValueError('Invalid launchd throttle interval')
    return {
        'Label': label,
        'ProgramArguments': program_arguments,
        'RunAtLoad': True,
        'KeepAlive': True,
        'ThrottleInterval': throttle_seconds,
    }
