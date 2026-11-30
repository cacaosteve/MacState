#!/usr/bin/env python3
"""HTTP/Postgres integration checks, plus the real signed Mac agent. No secrets printed."""
import concurrent.futures, datetime, hashlib, http.client, http.cookiejar, http.server, json, os, pathlib, plistlib, re, socket, stat, subprocess, threading, time, urllib.error, urllib.parse, urllib.request, uuid
ROOT=pathlib.Path(__file__).resolve().parent.parent
RUNTIME=json.loads((ROOT/'.local/runtime.json').read_text()); BASE=RUNTIME['PUBLIC_ORIGIN']
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
class Web:
    def __init__(self):
        self.cookies=http.cookiejar.CookieJar()
        self.opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookies),NoRedirect())
    def request(self,path,body=None,headers=None,form=False):
        headers=dict(headers or {})
        if body is not None:
            headers['Content-Type']='application/x-www-form-urlencoded' if form else 'application/json'
            body=(urllib.parse.urlencode(body) if form else json.dumps(body)).encode()
        req=urllib.request.Request(BASE+path,data=body,headers=headers)
        try:
            with self.opener.open(req,timeout=25) as response: return response.status,response.read().decode(),response.headers
        except urllib.error.HTTPError as error: return error.code,error.read().decode(),error.headers

def sql(statement):
    result=subprocess.run(['docker','compose','--env-file',str(ROOT/'.local/postgres.env'),'-f',str(ROOT/'Server/compose.yaml'),
        'exec','-T','postgres','psql','-U','macstate','-d','macstate','-tA','-v','ON_ERROR_STOP=1'],input=statement,text=True,capture_output=True,check=True)
    return result.stdout.strip()
def digest(token): return hashlib.sha256(token.encode()).hexdigest()
def field(html): return re.search(r'name="csrf" value="([a-f0-9]+)"',html).group(1)
def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00','Z')
def helper(arguments,input=None,success=True):
    result=subprocess.run([str(ROOT/'.stage/bin/macstatesync')]+arguments,input=input,text=True,capture_output=True,timeout=45)
    assert (result.returncode==0)==success, 'Unexpected sync helper outcome: '+result.stderr
    return result

class AckLossProxy:
    """Test-only proxy: commit upstream, then drop or alter its acknowledgment."""
    def __init__(self):
        self.drop_responses=True
        self.batch_id_override=None
        self.policy_override=None
        self.interval_override=None
        self.records=[]
        self.delivered=[]
        self.errors=[]
        self.lock=threading.Lock()
        proxy=self
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version='HTTP/1.1'
            def log_message(self,*args): pass  # Never log request credentials.
            def do_POST(self):
                connection=None
                try:
                    assert self.path=='/api/v1/check-ins', 'Unexpected proxy route'
                    length=int(self.headers.get('Content-Length','0'))
                    assert 0 < length <= 512_000, 'Unexpected request size'
                    body=self.rfile.read(length)
                    upstream=urllib.parse.urlsplit(BASE)
                    client=http.client.HTTPSConnection if upstream.scheme=='https' else http.client.HTTPConnection
                    connection=client(upstream.hostname,upstream.port,timeout=20)
                    connection.request('POST',self.path,body=body,headers={
                        'Content-Type':'application/json',
                        'Authorization':self.headers.get('Authorization','')})
                    response=connection.getresponse()
                    acknowledgment=response.read()
                    assert response.status==200, 'Upstream did not accept the check-in'
                    ack=json.loads(acknowledgment)
                    assert ack['batchID'].lower()==json.loads(body)['batchID'].lower(), 'Unexpected upstream acknowledgment'
                    with proxy.lock:
                        drop=proxy.drop_responses
                        proxy.records.append((body,ack,drop))
                        downstream=dict(ack)
                        if proxy.batch_id_override is not None:
                            downstream['batchID']=proxy.batch_id_override
                        if proxy.policy_override is not None:
                            downstream['policy']=dict(proxy.policy_override)
                        if proxy.interval_override is not None:
                            downstream['checkInSeconds']=proxy.interval_override
                        if not drop: proxy.delivered.append((body,downstream))
                    if drop:
                        # Vapor returns 200 only after its transaction commits.
                        # Do not send even the HTTP status/headers to the agent.
                        self.close_connection=True
                        self.connection.shutdown(socket.SHUT_RDWR)
                        self.connection.close()
                        return
                    acknowledgment=json.dumps(downstream).encode()
                    self.send_response(200)
                    self.send_header('Content-Type','application/json')
                    self.send_header('Content-Length',str(len(acknowledgment)))
                    self.send_header('Connection','close')
                    self.end_headers()
                    self.wfile.write(acknowledgment)
                    self.close_connection=True
                except Exception as error:
                    with proxy.lock: proxy.errors.append(str(error))
                    self.close_connection=True
                finally:
                    if connection: connection.close()
        self.server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.origin='http://127.0.0.1:'+str(self.server.server_port)
    def __enter__(self):
        self.thread.start()
        return self
    def __exit__(self,*args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

def test_lost_acknowledgment(syncdir,credential_file,credential):
    approved=credential_file.read_bytes()
    device_id=str(uuid.UUID(credential['deviceID']))
    def receipt_count(batch_id):
        return sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+device_id+
                   "' AND batch_id='"+str(uuid.UUID(batch_id))+"';")
    def device_state():
        return sql("SELECT json_build_object('last_seen',last_seen,'observed_at',observed_at,'report',latest_report)::text FROM devices WHERE id='"+device_id+"';")
    assert not (syncdir/'pending.json').exists(), 'Lost-ack test must start without a pending batch'
    try:
        with AckLossProxy() as proxy:
            redirected=dict(credential,serverURL=proxy.origin)
            credential_file.write_text(json.dumps(redirected))
            # Every response is dropped during this attempt, including any
            # transparent URLSession retries. The helper must report failure.
            helper(['once','--directory',str(syncdir)],success=False)
            pending=(syncdir/'pending.json').read_bytes()
            batch_id=json.loads(pending)['batchID']
            with proxy.lock:
                dropped=list(proxy.records)
                assert not proxy.errors, 'Proxy failed before simulating acknowledgment loss'
            assert dropped, 'No committed upstream response was actually dropped'
            assert all(body==pending and was_dropped for body,ack,was_dropped in dropped), 'Dropped attempt did not use the saved batch'
            assert receipt_count(batch_id)=='1', 'Server must have committed exactly one receipt despite the client failure'
            committed_state=device_state()
            assert json.loads(committed_state)['report'] is not None, 'Server did not persist the accepted snapshot'
            assert json.loads((syncdir/'status.json').read_text())['pending'] is True

            with proxy.lock: proxy.drop_responses=False
            helper(['once','--directory',str(syncdir)])
            with proxy.lock:
                retries=list(proxy.records[len(dropped):])
                assert not proxy.errors, 'Proxy failed while returning the retry acknowledgment'
            assert retries, 'Agent did not retry through the same endpoint'
            assert all(body==pending and not was_dropped for body,ack,was_dropped in retries), 'Retry generated a different batch or body'
            assert all(ack['batchID'].lower()==batch_id.lower() for body,ack,was_dropped in retries)
            assert receipt_count(batch_id)=='1', 'Retry created a duplicate check-in receipt'
            assert device_state()==committed_state, 'Retry reapplied device report/contact side effects'
            assert not (syncdir/'pending.json').exists(), 'Validated retry acknowledgment did not clear pending batch'
            status=json.loads((syncdir/'status.json').read_text())
            assert status['pending'] is False and status['message']=='Connected' and status['lastCheckIn']
        print('PASS: accepted check-in with lost acknowledgment, identical durable-batch retry, one Postgres receipt, no reapplied side effects, pending cleared only after acknowledgment')
    finally:
        credential_file.write_bytes(approved)

def test_mismatched_acknowledgment(syncdir,credential_file,credential):
    approved=credential_file.read_bytes()
    device_id=str(uuid.UUID(credential['deviceID']))
    wrong_id=str(uuid.UUID(int=0))  # Valid UUID, guaranteed unlike a generated v4 batch.
    def receipt_count(batch_id):
        return sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+device_id+
                   "' AND batch_id='"+str(uuid.UUID(batch_id))+"';")
    def device_state():
        return sql("SELECT json_build_object('last_seen',last_seen,'observed_at',observed_at,'report',latest_report)::text FROM devices WHERE id='"+device_id+"';")
    assert not (syncdir/'pending.json').exists(), 'Wrong-ack test must start without a pending batch'
    previous_success=json.loads((syncdir/'status.json').read_text())['lastCheckIn']
    try:
        with AckLossProxy() as proxy:
            proxy.drop_responses=False
            proxy.batch_id_override=wrong_id
            credential_file.write_text(json.dumps(dict(credential,serverURL=proxy.origin)))
            failed=helper(['once','--directory',str(syncdir)],success=False)
            assert 'unsupported policy or acknowledgment' in failed.stderr.lower(), 'Failure was not acknowledgment validation'
            pending=(syncdir/'pending.json').read_bytes()
            batch_id=json.loads(pending)['batchID']
            assert uuid.UUID(batch_id)!=uuid.UUID(wrong_id)
            with proxy.lock:
                accepted=list(proxy.records)
                altered=list(proxy.delivered)
                assert not proxy.errors, 'Proxy failed instead of returning the wrong batch ID'
            assert accepted and len(altered)==len(accepted), 'No altered acknowledgment was returned'
            for (body,upstream,was_dropped),(sent_body,downstream) in zip(accepted,altered):
                assert body==sent_body==pending and not was_dropped
                assert uuid.UUID(upstream['batchID'])==uuid.UUID(batch_id)
                assert downstream==dict(upstream,batchID=wrong_id), 'Proxy changed fields other than the batch ID'
                assert upstream['policy']=={'identifier':'managed-file-v1','revision':1}
                assert 5 <= upstream['checkInSeconds'] <= 300
            assert receipt_count(batch_id)=='1', 'Server did not commit the check-in'
            committed_state=device_state()
            status=json.loads((syncdir/'status.json').read_text())
            assert status['pending'] is True and status['lastCheckIn']==previous_success
            assert 'unsupported policy or acknowledgment' in status['message'].lower()

            # Another wrong acknowledgment must not replace or clear the saved batch.
            helper(['once','--directory',str(syncdir)],success=False)
            assert (syncdir/'pending.json').read_bytes()==pending
            assert receipt_count(batch_id)=='1' and device_state()==committed_state
            with proxy.lock:
                assert not proxy.errors
                assert len(proxy.delivered)>len(altered), 'Missing second invalid-ack attempt'
                assert all(body==pending and ack['batchID']==wrong_id for body,ack in proxy.delivered)
                invalid_count=len(proxy.delivered)
                proxy.batch_id_override=None

            # Keep endpoint, credentials, policy, and batch fixed; correct only the acknowledgment ID.
            helper(['once','--directory',str(syncdir)])
            with proxy.lock:
                matching=list(proxy.delivered[invalid_count:])
                assert not proxy.errors
            assert matching and all(body==pending and uuid.UUID(ack['batchID'])==uuid.UUID(batch_id)
                                    for body,ack in matching)
            assert receipt_count(batch_id)=='1' and device_state()==committed_state
            assert not (syncdir/'pending.json').exists(), 'Matching acknowledgment did not clear the pending batch'
            status=json.loads((syncdir/'status.json').read_text())
            assert status['pending'] is False and status['message']=='Connected' and status['lastCheckIn']
        print('PASS: wrong acknowledgment ID rejected, pending bytes and success timestamp retained, repeat retry unchanged, matching ID clears batch, one receipt with no reapplied side effects')
    finally:
        credential_file.write_bytes(approved)

def test_unsupported_policy_acknowledgment(syncdir,credential_file,credential):
    approved=credential_file.read_bytes()
    device_id=str(uuid.UUID(credential['deviceID']))
    supported={'identifier':'managed-file-v1','revision':1}
    unsupported={'identifier':'managed-file-v1','revision':2}
    def receipt_count(batch_id):
        return sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+device_id+
                   "' AND batch_id='"+str(uuid.UUID(batch_id))+"';")
    def device_state():
        return sql("SELECT json_build_object('last_seen',last_seen,'observed_at',observed_at,'report',latest_report)::text FROM devices WHERE id='"+device_id+"';")
    assert not (syncdir/'pending.json').exists(), 'Policy-ack test must start without a pending batch'
    previous_success=json.loads((syncdir/'status.json').read_text())['lastCheckIn']
    try:
        with AckLossProxy() as proxy:
            proxy.drop_responses=False
            proxy.policy_override=unsupported
            credential_file.write_text(json.dumps(dict(credential,serverURL=proxy.origin)))
            failed=helper(['once','--directory',str(syncdir)],success=False)
            assert 'unsupported policy or acknowledgment' in failed.stderr.lower(), 'Failure was not acknowledgment validation'
            pending=(syncdir/'pending.json').read_bytes()
            batch_id=json.loads(pending)['batchID']
            with proxy.lock:
                accepted=list(proxy.records)
                altered=list(proxy.delivered)
                assert not proxy.errors, 'Proxy failed instead of returning an unsupported policy'
            assert accepted and len(accepted)==len(altered), 'No policy-altered acknowledgment was returned'
            for (body,upstream,was_dropped),(sent_body,downstream) in zip(accepted,altered):
                assert body==sent_body==pending and not was_dropped
                assert uuid.UUID(upstream['batchID'])==uuid.UUID(downstream['batchID'])==uuid.UUID(batch_id)
                assert upstream['policy']==supported and 5 <= upstream['checkInSeconds'] <= 300
                assert downstream==dict(upstream,policy=unsupported), 'Proxy changed fields other than policy'
            assert receipt_count(batch_id)=='1', 'Server did not commit the accepted batch'
            committed_state=device_state()
            status=json.loads((syncdir/'status.json').read_text())
            assert status['pending'] is True and status['lastCheckIn']==previous_success
            assert 'unsupported policy or acknowledgment' in status['message'].lower()

            helper(['once','--directory',str(syncdir)],success=False)
            assert (syncdir/'pending.json').read_bytes()==pending, 'Invalid policy replaced or cleared the pending batch'
            assert receipt_count(batch_id)=='1' and device_state()==committed_state
            with proxy.lock:
                assert not proxy.errors
                assert len(proxy.delivered)>len(altered), 'Missing second unsupported-policy attempt'
                assert all(body==pending and ack['policy']==unsupported and uuid.UUID(ack['batchID'])==uuid.UUID(batch_id)
                           for body,ack in proxy.delivered)
                invalid_count=len(proxy.delivered)
                proxy.policy_override=None

            # Keep the matching batch ID, interval, endpoint, and request fixed;
            # correct only the policy descriptor in the downstream response.
            helper(['once','--directory',str(syncdir)])
            with proxy.lock:
                matching=list(proxy.delivered[invalid_count:])
                assert not proxy.errors
            assert matching and all(body==pending and ack['policy']==supported and uuid.UUID(ack['batchID'])==uuid.UUID(batch_id)
                                    for body,ack in matching)
            assert receipt_count(batch_id)=='1' and device_state()==committed_state
            assert not (syncdir/'pending.json').exists(), 'Supported policy acknowledgment did not clear pending batch'
            status=json.loads((syncdir/'status.json').read_text())
            assert status['pending'] is False and status['message']=='Connected' and status['lastCheckIn']
        print('PASS: correct batch ID with unsupported policy rejected, pending bytes and success timestamp retained, policy-only correction clears batch, one receipt and no repeated side effects')
    finally:
        credential_file.write_bytes(approved)

def test_invalid_interval_acknowledgment(syncdir,credential_file,credential):
    approved=credential_file.read_bytes()
    device_id=str(uuid.UUID(credential['deviceID']))
    supported={'identifier':'managed-file-v1','revision':1}
    def receipt_count(batch_id):
        return sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+device_id+
                   "' AND batch_id='"+str(uuid.UUID(batch_id))+"';")
    def device_state():
        return sql("SELECT json_build_object('last_seen',last_seen,'observed_at',observed_at,'report',latest_report)::text FROM devices WHERE id='"+device_id+"';")
    assert not (syncdir/'pending.json').exists(), 'Interval-ack test must start without a pending batch'
    previous_success=json.loads((syncdir/'status.json').read_text())['lastCheckIn']
    assert previous_success, 'Interval test needs a previous successful check-in'
    pending=None
    committed_state=None
    try:
        with AckLossProxy() as proxy:
            proxy.drop_responses=False
            credential_file.write_text(json.dumps(dict(credential,serverURL=proxy.origin)))
            # Both values decode as valid integers, but lie just outside 5...300.
            for invalid_interval in [4,301]:
                with proxy.lock:
                    proxy.interval_override=invalid_interval
                    start=len(proxy.records)
                    sent_start=len(proxy.delivered)
                failed=helper(['once','--directory',str(syncdir)],success=False)
                assert 'unsupported policy or acknowledgment' in failed.stderr.lower(), 'Failure was not acknowledgment validation'
                saved=(syncdir/'pending.json').read_bytes()
                if pending is None: pending=saved
                assert saved==pending, 'Invalid interval replaced or cleared the pending batch'
                batch_id=json.loads(pending)['batchID']
                with proxy.lock:
                    accepted=list(proxy.records[start:])
                    altered=list(proxy.delivered[sent_start:])
                    assert not proxy.errors, 'Proxy failed instead of returning an invalid interval'
                assert accepted and len(accepted)==len(altered), 'No interval-altered acknowledgment was returned'
                for (body,upstream,was_dropped),(sent_body,downstream) in zip(accepted,altered):
                    assert body==sent_body==pending and not was_dropped
                    assert uuid.UUID(upstream['batchID'])==uuid.UUID(downstream['batchID'])==uuid.UUID(batch_id)
                    assert upstream['policy']==downstream['policy']==supported
                    assert 5 <= upstream['checkInSeconds'] <= 300
                    assert downstream==dict(upstream,checkInSeconds=invalid_interval), 'Proxy changed fields other than the interval'
                assert receipt_count(batch_id)=='1', 'Invalid-interval retry created a duplicate receipt'
                actual_state=device_state()
                if committed_state is None: committed_state=actual_state
                assert actual_state==committed_state, 'Invalid-interval retry reapplied device side effects'
                status=json.loads((syncdir/'status.json').read_text())
                assert status['pending'] is True and status['lastCheckIn']==previous_success
                assert 'unsupported policy or acknowledgment' in status['message'].lower()

            with proxy.lock:
                invalid_count=len(proxy.delivered)
                proxy.interval_override=None
            # Keep endpoint, credentials, batch ID, policy, and pending request
            # unchanged; restore only the genuine supported response interval.
            helper(['once','--directory',str(syncdir)])
            with proxy.lock:
                matching=list(proxy.delivered[invalid_count:])
                assert not proxy.errors
            assert matching and all(body==pending and uuid.UUID(ack['batchID'])==uuid.UUID(batch_id)
                                    and ack['policy']==supported and 5 <= ack['checkInSeconds'] <= 300
                                    for body,ack in matching)
            assert receipt_count(batch_id)=='1' and device_state()==committed_state
            assert not (syncdir/'pending.json').exists(), 'Corrected interval did not clear pending batch'
            status=json.loads((syncdir/'status.json').read_text())
            assert status['pending'] is False and status['message']=='Connected' and status['lastCheckIn']
        print('PASS: correct ID/policy with intervals 4 and 301 rejected, same pending batch and success timestamp retained, interval-only correction clears batch, one receipt and no repeated side effects')
    finally:
        credential_file.write_bytes(approved)

def test_boundary_interval_acknowledgments(syncdir,credential_file,credential):
    approved=credential_file.read_bytes()
    device_id=str(uuid.UUID(credential['deviceID']))
    supported={'identifier':'managed-file-v1','revision':1}
    completed_batches=set()
    def receipt_count(batch_id):
        return sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+device_id+
                   "' AND batch_id='"+str(uuid.UUID(batch_id))+"';")
    def device_state():
        return sql("SELECT json_build_object('last_seen',last_seen,'observed_at',observed_at,'report',latest_report)::text FROM devices WHERE id='"+device_id+"';")
    try:
        for boundary in [5,300]:
            assert not (syncdir/'pending.json').exists(), f'{boundary}: previous batch was not cleared'
            with AckLossProxy() as proxy:
                credential_file.write_text(json.dumps(dict(credential,serverURL=proxy.origin)))
                # Establish a real agent-created pending batch by withholding its
                # first acknowledgment, not by manufacturing a pending file.
                helper(['once','--directory',str(syncdir)],success=False)
                pending=(syncdir/'pending.json').read_bytes()
                batch_id=json.loads(pending)['batchID']
                assert batch_id not in completed_batches, 'Boundary cases must use distinct batches'
                with proxy.lock:
                    dropped=list(proxy.records)
                    assert not proxy.errors
                assert dropped and all(body==pending and was_dropped for body,ack,was_dropped in dropped)
                assert receipt_count(batch_id)=='1'
                committed_state=device_state()
                assert json.loads((syncdir/'status.json').read_text())['pending'] is True
                with proxy.lock:
                    start=len(proxy.records)
                    sent_start=len(proxy.delivered)
                    proxy.drop_responses=False
                    proxy.interval_override=boundary

                helper(['once','--directory',str(syncdir)])
                with proxy.lock:
                    accepted=list(proxy.records[start:])
                    delivered=list(proxy.delivered[sent_start:])
                    assert not proxy.errors, f'{boundary}: proxy did not deliver a valid response'
                assert accepted and len(accepted)==len(delivered), f'{boundary}: missing boundary acknowledgment'
                for (body,upstream,was_dropped),(sent_body,downstream) in zip(accepted,delivered):
                    assert body==sent_body==pending and not was_dropped
                    assert uuid.UUID(upstream['batchID'])==uuid.UUID(downstream['batchID'])==uuid.UUID(batch_id)
                    assert upstream['policy']==downstream['policy']==supported
                    assert downstream==dict(upstream,checkInSeconds=boundary), f'{boundary}: non-interval response fields changed'
                    assert downstream['checkInSeconds']==boundary
                assert not (syncdir/'pending.json').exists(), f'{boundary}: accepted boundary did not clear pending batch'
                status=json.loads((syncdir/'status.json').read_text())
                assert status['pending'] is False and status['message']=='Connected' and status['lastCheckIn']
                assert receipt_count(batch_id)=='1', f'{boundary}: retry duplicated the receipt'
                assert device_state()==committed_state, f'{boundary}: retry reapplied report/contact side effects'
                completed_batches.add(batch_id)
        assert len(completed_batches)==2
        print('PASS: inclusive intervals 5 and 300 accepted with correct ID/policy, distinct real pending batches cleared, one receipt per batch and no repeated side effects')
    finally:
        credential_file.write_bytes(approved)

def main():
    web=Web(); api=Web(); tokens=[]; device_ids=[]; agent_job=None
    run=uuid.uuid4().hex[:8]; agentroot=ROOT/'.local'/('integration-'+run); agentroot.mkdir(mode=0o700)
    origin={'Origin':BASE}
    def create_token(label='Integration test'):
        code,page,_=web.request('/enrollments',{'csrf':csrf,'label':label+' '+run},origin,form=True)
        assert code==200, 'Enrollment-token form failed'
        token=re.search(r'id="enrollment-token">([a-f0-9]{64})</code>',page).group(1)
        tokens.append(token); return token
    try:
        assert web.request('/')[0]==303
        code,login,headers=web.request('/login'); assert code==200
        login_csrf=field(login)
        assert web.request('/login',{'email':RUNTIME['ADMIN_EMAIL'],'password':'wrong','csrf':login_csrf},origin,form=True)[0]==401
        assert web.request('/login',{'email':RUNTIME['ADMIN_EMAIL'],'password':RUNTIME['ADMIN_PASSWORD'],'csrf':'wrong'},origin,form=True)[0]==403
        assert web.request('/login',{'email':RUNTIME['ADMIN_EMAIL'],'password':RUNTIME['ADMIN_PASSWORD'],'csrf':login_csrf},{'Origin':'https://other.invalid'},form=True)[0]==403
        code,_,_=web.request('/login',{'email':RUNTIME['ADMIN_EMAIL'],'password':RUNTIME['ADMIN_PASSWORD'],'csrf':login_csrf},origin,form=True)
        assert code==303
        session=next(c for c in web.cookies if c.name=='macstate_session')
        assert 'HttpOnly' in session._rest and session._rest.get('SameSite','').lower()=='lax'
        _,dashboard,_=web.request('/'); csrf=field(dashboard)
        assert web.request('/enrollments',{'csrf':'wrong','label':'no'},origin,form=True)[0]==403
        token=create_token('Integration <script>alert(1)</script>')
        _,dashboard,_=web.request('/'); assert token not in dashboard
        assert '<script>alert(1)</script>' not in dashboard and '&lt;script&gt;' in dashboard
        assert api.request('/api/v1/enroll',{'token':'0'*64,'name':'Mac','platformVersion':'macOS'})[0]==401
        enrollment={'token':token,'name':'Integration <script>alert(1)</script>','platformVersion':'macOS test'}
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lambda _: Web().request('/api/v1/enroll',enrollment),range(2)))
        assert sorted(x[0] for x in results)==[200,401], 'Token was not atomically single-use'
        enrolled=json.loads(next(x[1] for x in results if x[0]==200)); device_ids.append(enrolled['deviceID'])
        assert api.request('/api/v1/enroll',enrollment)[0]==401
        assert sql("SELECT token_hash FROM devices WHERE id='"+enrolled['deviceID']+"';")==digest(enrolled['deviceToken'])
        assert sql("SELECT token_hash FROM enrollment_tokens WHERE token_hash='"+digest(token)+"';")==digest(token)
        headers={'Authorization':'Bearer '+enrolled['deviceToken']}
        assert api.request('/api/v1/policy')[0]==401
        assert api.request('/api/v1/policy',headers=headers)[0]==200
        report={'protocolVersion':1,'observation':{'compliant':True,'reasons':[]},'repaired':False,'events':[]}
        batch={'batchID':str(uuid.uuid4()),'observedAt':now(),'policy':{'identifier':'managed-file-v1','revision':1},'report':report}
        assert api.request('/api/v1/check-ins',batch)[0]==401
        for _ in range(2): assert api.request('/api/v1/check-ins',batch,headers)[0]==200
        assert sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+enrolled['deviceID']+"' AND batch_id='"+batch['batchID']+"';")=='1'
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            assert all(x[0]==200 for x in pool.map(lambda _: Web().request('/api/v1/check-ins',batch,headers),range(2)))
        bad=dict(batch); bad['policy']={'identifier':'arbitrary-shell-command','revision':1}
        assert api.request('/api/v1/check-ins',bad,headers)[0]==422
        _,detail,_=web.request('/devices/'+enrolled['deviceID']); assert '&lt;script&gt;' in detail and '<script>' not in detail
        expired=create_token('Integration expired')
        sql("UPDATE enrollment_tokens SET expires_at=NOW()-INTERVAL '1 hour' WHERE token_hash='"+digest(expired)+"';")
        assert api.request('/api/v1/enroll',{'token':expired,'name':'Mac','platformVersion':'macOS'})[0]==401
        revoked=create_token('Integration revoked')
        rid=sql("SELECT id FROM enrollment_tokens WHERE token_hash='"+digest(revoked)+"';")
        assert web.request('/enrollments/'+rid+'/revoke',{'csrf':csrf},origin,form=True)[0]==303
        assert api.request('/api/v1/enroll',{'token':revoked,'name':'Mac','platformVersion':'macOS'})[0]==401
        assert web.request('/devices/'+enrolled['deviceID']+'/revoke',{'csrf':'wrong'},origin,form=True)[0]==403
        assert web.request('/devices/'+enrolled['deviceID']+'/revoke',{'csrf':csrf},origin,form=True)[0]==303
        assert api.request('/api/v1/check-ins',batch,headers)[0]==401
        print('PASS: admin login/cookies/CSRF/origin, HTML escaping, concurrent single-use enrollment, expiry, token hashes, idempotency, policy limits, revocation')
        # Exercise the real CLI/XPC, local enforcement, and outbound network helper.
        subprocess.run([str(ROOT/'scripts/build.sh')],check=True,stdout=subprocess.DEVNULL)
        state=agentroot/'state';state.mkdir(mode=0o700)
        def pin(binary):
            text=subprocess.run(['/usr/bin/codesign','-dvvvv',str(binary)],capture_output=True,text=True,check=True).stderr
            return 'cdhash H"'+re.search(r'^CDHash=([a-f0-9]{40})$',text,re.M).group(1)+'"'
        cli=ROOT/'.stage/bin/macstate'; daemon=ROOT/'.stage/bin/macstated'
        name=f'dev.macstate.integration.{os.getuid()}.{run}'; agent_job=f'gui/{os.getuid()}/'+name
        config=agentroot/'config.json'
        config.write_text(json.dumps(dict(serviceName=name,stateDirectory=str(state),allowedUID=os.getuid(),
            clientRequirement=pin(cli),serverRequirement=pin(daemon),intervalSeconds=2)))
        plist=agentroot/'agent.plist';plist.write_bytes(plistlib.dumps(dict(Label=name,ProgramArguments=[str(daemon),'--config',str(config)],
            MachServices={name:True},RunAtLoad=True,KeepAlive=True,ThrottleInterval=10)))
        subprocess.run(['/bin/launchctl','bootstrap',f'gui/{os.getuid()}',str(plist)],check=True)
        for attempt in range(5):
            ready=subprocess.run([str(cli),'--lab-config',str(config),'status'],capture_output=True,text=True,timeout=30)
            if ready.returncode==0: break
            time.sleep(.2)
        assert ready.returncode==0, 'Policy service did not start'
        syncdir=agentroot/'sync'
        token=create_token('Integration real agent')
        helper(['enroll','--directory',str(syncdir)],json.dumps(dict(serverURL=BASE,token=token,name='Integration real agent '+run,
            cliPath=str(cli),configPath=str(config))))
        credential_file=syncdir/'credential.json'; credential=json.loads(credential_file.read_text());device_ids.append(credential['deviceID'])
        assert stat.S_IMODE(credential_file.stat().st_mode)==0o600
        helper(['once','--directory',str(syncdir)])
        assert json.loads(sql("SELECT latest_report FROM devices WHERE id='"+credential['deviceID']+"';"))['observation']['compliant']
        test_lost_acknowledgment(syncdir,credential_file,credential)
        test_mismatched_acknowledgment(syncdir,credential_file,credential)
        test_unsupported_policy_acknowledgment(syncdir,credential_file,credential)
        test_invalid_interval_acknowledgment(syncdir,credential_file,credential)
        test_boundary_interval_acknowledgments(syncdir,credential_file,credential)
        # A failed request leaves one durable batch, reused rather than regenerated.
        approved=credential_file.read_text(); credential['serverURL']='http://127.0.0.1:1'
        credential_file.write_text(json.dumps(credential))
        helper(['once','--directory',str(syncdir)],success=False)
        pending=(syncdir/'pending.json').read_bytes()
        helper(['once','--directory',str(syncdir)],success=False)
        assert (syncdir/'pending.json').read_bytes()==pending
        os.chmod(state/'managed.json',0o644); time.sleep(4)
        assert stat.S_IMODE((state/'managed.json').stat().st_mode)==0o600, 'Offline enforcement stopped'
        credential_file.write_text(approved)
        helper(['once','--directory',str(syncdir)]);assert not (syncdir/'pending.json').exists()
        helper(['once','--directory',str(syncdir)])
        latest=json.loads(sql("SELECT latest_report FROM devices WHERE id='"+credential['deviceID']+"';"))
        assert any(e['trigger']=='timer' and e['outcome']=='repaired' and e['before']['metadata']['mode']=='0644' for e in latest['events'])
        assert web.request('/devices/'+credential['deviceID']+'/revoke',{'csrf':csrf},origin,form=True)[0]==303
        helper(['once','--directory',str(syncdir)],success=False)
        assert 'rejected' in json.loads((syncdir/'status.json').read_text())['message'].lower()
        assert web.request('/logout',{'csrf':csrf},origin,form=True)[0]==303
        assert web.request('/')[0]==303
        print('PASS: real agent enrollment, owner-only credential, signed XPC snapshot, offline pending-batch retry, offline repair, event upload, credential rejection, logout')
    finally:
        if agent_job: subprocess.run(['/bin/launchctl','bootout',agent_job],capture_output=True)
        if device_ids: sql("DELETE FROM devices WHERE id IN ("+','.join("'"+str(uuid.UUID(x))+"'" for x in device_ids)+");")
        if tokens: sql("DELETE FROM enrollment_tokens WHERE token_hash IN ("+','.join("'"+digest(x)+"'" for x in tokens)+");")
if __name__=='__main__': main()
