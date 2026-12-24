"""Password-change integration tests; called only by the isolated DB runner."""
import concurrent.futures
import threading
import time

def run(m):
    origin={'Origin':m.BASE}
    old=m.RUNTIME['ADMIN_PASSWORD']
    new='test-new-password-123456789!'
    def login(password, about_to_post=None):
        client=m.Web()
        code,page,_=client.request('/login')
        assert code==200
        csrf=m.field(page)
        if about_to_post is not None: about_to_post.set()
        code,_,_=client.request('/login',{'email':m.RUNTIME['ADMIN_EMAIL'],'password':password,'csrf':csrf},origin,form=True)
        return client,code
    first,code=login(old); assert code==303
    second,code=login(old); assert code==303
    assert m.Web().request('/account')[0]==303
    code,page,_=first.request('/account')
    assert code==200 and 'Change password' in page, 'Account password form is unavailable'
    csrf=m.field(page)
    form={'csrf':csrf,'currentPassword':old,'newPassword':new,'confirmPassword':new}
    assert m.Web().request('/account/password',form,origin,form=True)[0]==401
    assert first.request('/account/password',dict(form,csrf='wrong'),origin,form=True)[0]==403
    assert first.request('/account/password',form,{'Origin':'https://other.invalid'},form=True)[0]==403
    code,error,_=first.request('/account/password',dict(form,currentPassword='wrong'),origin,form=True)
    assert code==401 and old not in error and new not in error
    assert first.request('/account/password',dict(form,newPassword='short',confirmPassword='short'),origin,form=True)[0]==400
    assert first.request('/account/password',dict(form,confirmPassword='different-password'),origin,form=True)[0]==400
    assert first.request('/')[0]==200 and second.request('/')[0]==200
    # Hold the row so both requests verify the old password before either can
    # enter its transaction. Queue the password change first, then the login.
    lock=m.hold_admin_lock()
    def waiters_at_least(count):
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            waiting=int(m.sql("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%administrators%';"))
            if waiting>=count: return
            time.sleep(.1)
        raise AssertionError('Password requests did not reach the expected database lock')
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            try:
                changed=pool.submit(first.request,'/account/password',form,origin,True)
                waiters_at_least(1)
                login_ready=threading.Event()
                concurrent_login=pool.submit(login,old,login_ready)
                assert login_ready.wait(20), 'Concurrent login did not start'
                if getattr(m,'expect_multiple_db_waiters',True): waiters_at_least(2)
            finally:
                lock.stdin.write('ROLLBACK;\n\\q\n'); lock.stdin.flush()
                lock.wait(timeout=10)
            assert changed.result()[0]==303
            _,racing_code=concurrent_login.result()
            assert racing_code==401, 'Old-password login succeeded after the queued password change'
    finally:
        if lock.poll() is None:
            lock.stdin.write('ROLLBACK;\n\\q\n'); lock.stdin.flush()
            lock.wait(timeout=10)
    stored=m.sql("SELECT password_hash FROM administrators LIMIT 1;")
    assert stored.startswith('$2') and stored not in (old,new), 'Password was not stored as a bcrypt hash'
    assert first.request('/')[0]==303 and second.request('/')[0]==303, 'Existing sessions survived password change'
    _,code=login(old); assert code==401, 'Old password remained valid'
    replacement,code=login(new); assert code==303, 'New password did not work'
    code,page,_=replacement.request('/'); assert code==200
    reset='recovery-password-987654321!'
    invalid=m.run_password_reset(m.RUNTIME['ADMIN_EMAIL'],'short')
    assert invalid.returncode != 0 and replacement.request('/')[0]==200
    invalid=m.run_password_reset('missing@macstate.invalid',reset)
    assert invalid.returncode != 0 and replacement.request('/')[0]==200
    # As with the web form, recovery and old-password login must serialize.
    lock=m.hold_admin_lock()
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            try:
                recovered_job=pool.submit(m.run_password_reset,m.RUNTIME['ADMIN_EMAIL'],reset)
                waiters_at_least(1)
                login_ready=threading.Event()
                old_login_job=pool.submit(login,new,login_ready)
                assert login_ready.wait(20), 'Concurrent login did not start'
                if getattr(m,'expect_multiple_db_waiters',True): waiters_at_least(2)
            finally:
                lock.stdin.write('ROLLBACK;\n\\q\n'); lock.stdin.flush()
                lock.wait(timeout=10)
            recovered=recovered_job.result()
            _,racing_code=old_login_job.result()
            assert racing_code==401, 'Old-password login survived a concurrent local recovery'
    finally:
        if lock.poll() is None:
            lock.stdin.write('ROLLBACK;\n\\q\n'); lock.stdin.flush()
            lock.wait(timeout=10)
    assert recovered.returncode==0, 'Local password recovery failed'
    assert reset not in recovered.stdout and reset not in recovered.stderr
    assert replacement.request('/')[0]==303, 'Password recovery did not invalidate sessions'
    _,code=login(new); assert code==401, 'Previous password remained valid after recovery'
    restored,code=login(reset); assert code==303, 'Recovered password did not work'
    code,page,_=restored.request('/'); assert code==200
    if hasattr(m,'run_local_recovery'):
        wrapper_password='wrapper-recovery-password-123!'
        m.run_local_recovery(m.RUNTIME['ADMIN_EMAIL'],wrapper_password)
        assert restored.request('/')[0]==303
        _,code=login(reset); assert code==401
        final,code=login(wrapper_password); assert code==303
        code,page,_=final.request('/'); assert code==200
    else:
        final=restored
    assert final.request('/logout',{'csrf':m.field(page)},origin,form=True)[0]==303
    print('PASS: isolated password change and local recovery validate input, invalidate sessions, and rotate the password')
