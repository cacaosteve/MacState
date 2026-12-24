#!/usr/bin/env python3
"""Restore a self-host backup into an isolated database for inspection."""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('macstate_selfhost_compose', ROOT/'scripts/selfhost-compose.py')
compose = importlib.util.module_from_spec(spec); spec.loader.exec_module(compose)
init = compose.init

def rehearse(config, archive, *, run=subprocess.run, name=None):
    config, values = compose.load_config(config)
    archive = Path(archive).absolute()
    info = archive.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or
        info.st_mode & 0o077 or not 0 < info.st_size <= 8*1024*1024*1024):
        raise ValueError('Backup must be a private, owner-only regular file under 8 GiB')
    init.require_private(archive)
    original = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    digest = hashlib.sha256()
    with archive.open('rb') as source:
        opened = os.fstat(source.fileno())
        if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) != original:
            raise ValueError('Backup changed while opening')
        for block in iter(lambda: source.read(1024*1024), b''):
            digest.update(block)
    archive_digest = digest.digest()
    database = name or 'macstate_recovery_' + secrets.token_hex(8)
    if not database.startswith('macstate_recovery_') or len(database) > 63 or not database.replace('_', '').isalnum():
        raise ValueError('Recovery database name must start with macstate_recovery_ and use letters, numbers, and underscores')
    env = compose.environment(os.environ)
    docker = ['docker','compose','--project-name',values['MACSTATE_PROJECT_NAME'],'--env-file',str(config),
              '-f',str(ROOT/'Server/compose.selfhost.yaml'),'exec','-T','database']
    def execute(args, **kwargs):
        return run(docker+args,check=True,timeout=180,env=env,stderr=subprocess.PIPE,**kwargs)
    # CREATE DATABASE fails if the name already exists; never reuse or overwrite it.
    execute(['createdb','-U','macstate',database],stdout=subprocess.DEVNULL)
    try:
        execute(['psql','-U','macstate','-d','postgres','-v','ON_ERROR_STOP=1','-c',
                 'REVOKE ALL ON DATABASE "'+database+'" FROM PUBLIC'],stdout=subprocess.DEVNULL)
        with archive.open('rb') as source:
            opened=os.fstat(source.fileno())
            if (opened.st_dev,opened.st_ino,opened.st_size,opened.st_mtime_ns)!=original:
                raise ValueError('Backup changed while opening')
            current_digest=hashlib.sha256()
            for block in iter(lambda: source.read(1024*1024), b''):
                current_digest.update(block)
            if current_digest.digest()!=archive_digest:
                raise ValueError('Backup content changed before restore')
            source.seek(0)
            execute(['pg_restore','-U','macstate','-d',database,'--exit-on-error','--no-owner','--no-privileges'],
                    stdin=source,stdout=subprocess.DEVNULL)
        validation = """
            SELECT COALESCE(string_agg(name, ', ' ORDER BY name), '')
            FROM (VALUES
              ('posture_policy row', (SELECT count(*) = 1 FROM posture_policy)),
              ('administrator row', (SELECT count(*) >= 1 FROM administrators)),
              ('devices table', (SELECT count(*) = 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='devices')),
              ('check_in_receipts table', (SELECT count(*) = 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='check_in_receipts')),
              ('repair_history table', (SELECT count(*) = 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='repair_history')),
              ('policy_history table', (SELECT count(*) = 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='policy_history')),
              ('device_name_history table', (SELECT count(*) = 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='device_name_history')),
              ('administrator_invites table', (SELECT count(*) = 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='administrator_invites')),
              ('administrator_access_history table', (SELECT count(*) = 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='administrator_access_history')),
              ('administrator_login_challenges table', (SELECT count(*) = 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='administrator_login_challenges')),
              ('administrator MFA challenge CSRF column', (SELECT count(*) = 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='administrator_login_challenges' AND column_name='csrf_hash')),
              ('administrator_mfa_recovery_codes table', (SELECT count(*) = 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='administrator_mfa_recovery_codes')),
              ('administrator_mfa_key_state table', (SELECT count(*) = 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='administrator_mfa_key_state')),
              ('administrator_mfa_policy row', (SELECT count(*) = 1 FROM administrator_mfa_policy)),
              ('alert_notification_cursor table', (SELECT count(*) = 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='alert_notification_cursor')),
              ('alert_notification_outbox table', (SELECT count(*) = 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='alert_notification_outbox')),
              ('administrator access columns', (SELECT count(*) = 3 FROM information_schema.columns WHERE table_schema='public' AND table_name='administrators' AND column_name IN ('disabled_at','disabled_by','role'))),
              ('administrator MFA columns', (SELECT count(*) = 4 FROM information_schema.columns WHERE table_schema='public' AND table_name='administrators' AND column_name IN ('mfa_secret_ciphertext','mfa_pending_secret_ciphertext','mfa_enabled_at','mfa_last_counter'))),
              ('administrator invite role column', (SELECT count(*) = 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='administrator_invites' AND column_name='role')),
              ('administrator role history columns', (SELECT count(*) = 2 FROM information_schema.columns WHERE table_schema='public' AND table_name='administrator_access_history' AND column_name IN ('old_role','new_role'))),
              ('alert cursor columns', (SELECT count(*) = 3 FROM information_schema.columns WHERE table_schema='public' AND table_name='alert_notification_cursor' AND column_name IN ('id','fingerprint','updated_at'))),
              ('alert outbox columns', (SELECT count(*) = 11 FROM information_schema.columns WHERE table_schema='public' AND table_name='alert_notification_outbox' AND column_name IN ('id','event_id','fingerprint','affected_count','created_at','attempt_count','next_attempt_at','claimed_at','delivered_at','last_error','is_test'))),
              ('administrator disabled constraint', (SELECT count(*) = 1 FROM information_schema.table_constraints WHERE table_schema='public' AND table_name='administrators' AND constraint_name='administrators_disabled_state_pair')),
              ('administrator role constraint', (SELECT count(*) = 1 FROM information_schema.table_constraints WHERE table_schema='public' AND table_name='administrators' AND constraint_name='administrators_role_valid')),
              ('invite role constraint', (SELECT count(*) = 1 FROM information_schema.table_constraints WHERE table_schema='public' AND table_name='administrator_invites' AND constraint_name='administrator_invites_role_valid')),
              ('administrator action constraint', (SELECT count(*) = 1 FROM information_schema.table_constraints WHERE table_schema='public' AND table_name='administrator_access_history' AND constraint_name='administrator_access_history_action_valid')),
              ('administrator MFA audit actions', (SELECT count(*) = 1 AND bool_and(pg_get_constraintdef(oid) LIKE '%mfa_enabled%' AND pg_get_constraintdef(oid) LIKE '%mfa_disabled%' AND pg_get_constraintdef(oid) LIKE '%recovery_code_used%' AND pg_get_constraintdef(oid) LIKE '%mfa_policy_required%' AND pg_get_constraintdef(oid) LIKE '%mfa_policy_optional%') FROM pg_constraint WHERE conname='administrator_access_history_action_valid')),
              ('administrator role pair constraint', (SELECT count(*) = 1 FROM information_schema.table_constraints WHERE table_schema='public' AND table_name='administrator_access_history' AND constraint_name='administrator_access_history_role_pair')),
              ('administrator role value constraint', (SELECT count(*) = 1 FROM information_schema.table_constraints WHERE table_schema='public' AND table_name='administrator_access_history' AND constraint_name='administrator_access_history_role_valid'))
            ) AS checks(name, ok)
            WHERE NOT ok
            """
        checks=execute(['psql','-U','macstate','-d',database,'-v','ON_ERROR_STOP=1','-tA','-c',validation],
                       stdout=subprocess.PIPE)
        failed=checks.stdout.decode().strip()
        if failed: raise RuntimeError('Restored database failed MacState schema checks: '+failed)
    except BaseException:
        # Keep failed databases for inspection; they may contain restored device data.
        raise
    final=archive.lstat()
    if (final.st_dev,final.st_ino,final.st_size,final.st_mtime_ns)!=original:
        raise RuntimeError('Backup changed during restore; inspect the recovery database: '+database)
    digest=hashlib.sha256()
    with archive.open('rb') as source:
        for block in iter(lambda: source.read(1024*1024), b''):
            digest.update(block)
    if digest.digest()!=archive_digest:
        raise RuntimeError('Backup content changed during restore; inspect the recovery database: '+database)
    return database

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',required=True)
    parser.add_argument('--archive',required=True)
    parser.add_argument('--name',help='Unused database name beginning macstate_recovery_')
    args=parser.parse_args()
    database=rehearse(args.config,args.archive,name=args.name)
    print('Restore rehearsal succeeded in database:',database)
    print('The active server configuration was not changed.')
    print('Inspect the database, then remove it when finished: dropdb -U macstate --if-exists --force '+database)

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,RuntimeError,UnicodeError,subprocess.SubprocessError) as error:
        print('Restore rehearsal failed:',str(error),file=sys.stderr);sys.exit(1)
