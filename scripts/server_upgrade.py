"""Guard local server deployment with a verified database backup."""

from server_backup import backup, current_server_url, require_matching_server


def deploy_with_backup(root, stage, config, existing_install, job_loaded, deploy_action,
                       backup_action=backup, archive_ready=lambda _: None):
    """Back up the target database before a replacement can start migrations.

    The caller holds the deployment lock throughout this function. A loaded
    server must still match runtime.json; an offline upgrade backs up the
    configured target, which is validated by the backup implementation.
    """
    archive = None
    if existing_install:
        def reader():
            target = config.get('DATABASE_URL')
            if job_loaded:
                running = current_server_url()
                require_matching_server(target, running)
                return running
            return target
        archive = backup_action(root, stage, server_url_reader=reader)
        archive_ready(archive)
    deploy_action()
    return archive
