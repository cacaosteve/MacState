#!/usr/bin/env python3
"""HTTP/Postgres integration checks, plus the real signed Mac agent. No secrets printed."""
import concurrent.futures, datetime, hashlib, http.client, http.cookiejar, http.server, json, os, pathlib, plistlib, re, shutil, socket, stat, subprocess, tempfile, threading, time, urllib.error, urllib.parse, urllib.request, uuid
from dev_paths import development_directory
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
            body=(urllib.parse.urlencode(body, doseq=True) if form else json.dumps(body)).encode()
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

class EnrollmentLossProxy:
    """Forward real enrollment, then discard the committed response."""
    def __init__(self, supports=True, resume_signal=None):
        self.drop=True; self.supports=supports; self.resume_signal=resume_signal
        self.records=[]; self.errors=[]; self.lock=threading.Lock()
        proxy=self
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version='HTTP/1.1'
            def log_message(self,*args): pass
            def do_GET(self):
                if self.path!='/api/v1/capabilities': self.send_error(404); return
                payload=json.dumps({'retryableEnrollment':proxy.supports}).encode()
                self.send_response(200); self.send_header('Content-Type','application/json')
                self.send_header('Content-Length',str(len(payload))); self.end_headers(); self.wfile.write(payload)
            def do_POST(self):
                connection=None
                try:
                    assert self.path in ('/api/v1/enroll','/api/v1/check-ins')
                    length=int(self.headers.get('Content-Length','0'))
                    assert 0<length<=(16384 if self.path=='/api/v1/enroll' else 512_000)
                    body=self.rfile.read(length)
                    upstream=urllib.parse.urlsplit(BASE)
                    client=http.client.HTTPSConnection if upstream.scheme=='https' else http.client.HTTPConnection
                    connection=client(upstream.hostname,upstream.port,timeout=20)
                    headers={'Content-Type':'application/json'}
                    if self.path=='/api/v1/check-ins': headers['Authorization']=self.headers.get('Authorization','')
                    connection.request('POST',self.path,body=body,headers=headers)
                    response=connection.getresponse(); data=response.read()
                    if self.path=='/api/v1/check-ins':
                        self.send_response(response.status); self.send_header('Content-Type','application/json')
                        self.send_header('Content-Length',str(len(data))); self.send_header('Connection','close')
                        self.end_headers(); self.wfile.write(data); self.close_connection=True; return
                    assert response.status==200, 'Upstream did not commit enrollment'
                    acknowledgment=json.loads(data)
                    with proxy.lock:
                        drop=proxy.drop and not (proxy.resume_signal and proxy.resume_signal.exists())
                        proxy.records.append((body,acknowledgment,drop))
                    if drop:
                        self.close_connection=True
                        self.connection.shutdown(socket.SHUT_RDWR); self.connection.close(); return
                    self.send_response(200); self.send_header('Content-Type','application/json')
                    self.send_header('Content-Length',str(len(data))); self.send_header('Connection','close')
                    self.end_headers(); self.wfile.write(data); self.close_connection=True
                except Exception as error:
                    with proxy.lock: proxy.errors.append(str(error))
                    self.close_connection=True
                finally:
                    if connection: connection.close()
        self.server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.origin='http://127.0.0.1:'+str(self.server.server_port)
    def __enter__(self): self.thread.start(); return self
    def __exit__(self,*args): self.server.shutdown(); self.server.server_close(); self.thread.join(timeout=5)

class AckLossProxy:
    """Test-only proxy: commit upstream, then drop or alter its acknowledgment."""
    def __init__(self):
        self.drop_responses=True
        self.batch_id_override=None
        self.policy_override=None
        self.interval_override=None
        self.response_mode='normal'
        self.redirect_requests=0
        self.stream_done=threading.Event()
        self.stream_results=[]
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
                    if self.path=='/redirect-sink':
                        with proxy.lock: proxy.redirect_requests+=1
                        self.send_response(204); self.send_header('Content-Length','0'); self.end_headers()
                        return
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
                        mode=proxy.response_mode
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
                    if mode=='redirect':
                        self.send_response(302)
                        self.send_header('Location',proxy.origin+'/redirect-sink')
                        self.send_header('Content-Length','0')
                        self.send_header('Connection','close')
                        self.end_headers(); self.close_connection=True
                        return
                    if mode=='exact':
                        acknowledgment += b' '*(512_000-len(acknowledgment))
                    if mode=='stream':
                        self.send_response(200)
                        self.send_header('Content-Type','application/json')
                        self.send_header('Transfer-Encoding','chunked')
                        self.send_header('Connection','close')
                        self.end_headers()
                        sent=0; closed=False
                        try:
                            self.connection.settimeout(10)
                            for chunk in [acknowledgment]+[b' '*65536]*512:
                                self.wfile.write(('%x\r\n'%len(chunk)).encode()+chunk+b'\r\n')
                                sent+=len(chunk)
                            self.wfile.write(b'0\r\n\r\n')
                        except (BrokenPipeError,ConnectionResetError,ConnectionAbortedError):
                            closed=True
                        finally:
                            with proxy.lock: proxy.stream_results.append((sent,closed))
                            proxy.stream_done.set()
                        self.close_connection=True
                        return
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

def test_bounded_acknowledgment(syncdir,credential_file,credential):
    approved=credential_file.read_bytes()
    device_id=str(uuid.UUID(credential['deviceID']))
    def receipt_count(batch_id):
        return sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+device_id+
                   "' AND batch_id='"+str(uuid.UUID(batch_id))+"';")
    assert not (syncdir/'pending.json').exists()
    try:
        with AckLossProxy() as proxy:
            credential_file.write_text(json.dumps(dict(credential,serverURL=proxy.origin)))
            for mode in ('exact','stream','redirect'):
                with proxy.lock:
                    start=len(proxy.records); proxy.drop_responses=True; proxy.response_mode='normal'
                helper(['once','--directory',str(syncdir)],success=False)
                pending=(syncdir/'pending.json').read_bytes(); batch_id=json.loads(pending)['batchID']
                assert receipt_count(batch_id)=='1'
                with proxy.lock: proxy.drop_responses=False; proxy.response_mode=mode
                result=helper(['once','--directory',str(syncdir)],success=(mode=='exact'))
                if mode in ('stream','redirect'):
                    expected='server response is too large' if mode=='stream' else 'http 302'
                    assert expected in result.stderr.lower()
                    assert not re.search(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])',result.stderr.lower()), \
                        'Bounded-response failure exposed a device token'
                    assert (syncdir/'pending.json').read_bytes()==pending
                    assert json.loads((syncdir/'status.json').read_text())['pending'] is True
                    if mode=='stream': assert proxy.stream_done.wait(10), 'Streaming proxy did not observe completion'
                    with proxy.lock:
                        if mode=='stream':
                            assert proxy.stream_results and all(closed and sent<32*1024*1024 for sent,closed in proxy.stream_results), \
                                'Agent read the complete oversized response instead of closing early'
                        else: assert proxy.redirect_requests==0, 'Agent followed a redirect'
                        proxy.response_mode='normal'
                    helper(['once','--directory',str(syncdir)])
                assert not (syncdir/'pending.json').exists() and receipt_count(batch_id)=='1'
                with proxy.lock:
                    assert not proxy.errors and all(body==pending for body,_,_ in proxy.records[start:])
        print('PASS: exact-size acknowledgment succeeds; oversized or redirected responses preserve the batch and retry safely')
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
                assert status['checkInSeconds']==boundary, f'{boundary}: acknowledged interval not saved'
                assert receipt_count(batch_id)=='1', f'{boundary}: retry duplicated the receipt'
                assert device_state()==committed_state, f'{boundary}: retry reapplied report/contact side effects'
                completed_batches.add(batch_id)
        assert len(completed_batches)==2
        print('PASS: inclusive intervals 5 and 300 accepted with correct ID/policy, distinct real pending batches cleared, one receipt per batch and no repeated side effects')
    finally:
        credential_file.write_bytes(approved)

def test_administrator_invites(web, csrf, origin, run):
    email=f'invite-{run}@example.test'
    raw_token=None
    try:
        assert web.request('/administrators/invites',{'csrf':'wrong','email':email},origin,form=True)[0]==403
        status,created,_=web.request('/administrators/invites',{'csrf':csrf,'email':email},origin,form=True)
        assert status==200
        raw_token=re.search(r'<code class="secret">([a-f0-9]{64})</code>',created).group(1)
        assert sql("SELECT count(*) FROM administrator_invites WHERE email='"+email+"' AND token_hash='"+digest(raw_token)+"';")== '1'
        recipient=Web(); _,form,_=recipient.request('/invite'); invite_csrf=field(form)
        password='Integration-Invite-Password-123'
        assert recipient.request('/invite',{'csrf':invite_csrf,'token':raw_token,'password':password,
            'confirmPassword':password},origin,form=True)[0]==303
        assert sql("SELECT consumed_at IS NOT NULL FROM administrator_invites WHERE email='"+email+"';")== 't'
        replay_csrf=field(recipient.request('/invite')[1])
        assert recipient.request('/invite',{'csrf':replay_csrf,'token':raw_token,'password':password,
            'confirmPassword':password},origin,form=True)[0]==401
        second=Web(); _,login,_=second.request('/login')
        assert second.request('/login',{'email':email,'password':password,'csrf':field(login)},origin,form=True)[0]==303
        assert second.request('/administrators')[0]==200
        print('PASS: invited administrator sets a password, signs in with full access, and the invite cannot be replayed')
    finally:
        sql("DELETE FROM administrator_invites WHERE email='"+email+"';")
        sql("DELETE FROM administrators WHERE email='"+email+"';")

def main():
    web=Web(); api=Web(); tokens=[]; device_ids=[]; agent_job=None
    run=uuid.uuid4().hex[:8]; agentroot=pathlib.Path(tempfile.mkdtemp(prefix='integration-'+run+'-',dir=development_directory()))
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
        test_administrator_invites(web, csrf, origin, run)
        # Every fixture sorts ahead of normal enrollments; the oldest must be on page 2.
        page_ids=[str(uuid.uuid4()) for _ in range(101)]
        device_ids.extend(page_ids)
        rows=["('"+device_id+"','Pagination "+run+"-"+str(index).zfill(3)+"','macOS','"+
              digest(device_id)+"','2200-01-01T00:00:00Z'::timestamptz + interval '"+str(index)+" seconds')"
              for index,device_id in enumerate(page_ids)]
        sql("INSERT INTO devices (id,name,platform_version,token_hash,enrolled_at) VALUES "+','.join(rows)+";")
        try:
            status,first,_=web.request('/?page=1')
            assert status==200 and 'Pagination '+run+'-100' in first and 'Pagination '+run+'-000' not in first
            assert 'href="/?page=2"' in first, 'Dashboard did not offer a next page'
            fleet_count=re.search(r'href="/alerts">View all (\d+) affected devices',first)
            assert fleet_count and int(fleet_count.group(1))>=101, 'Fleet alert count omitted older devices'
            status,second,_=web.request('/?page=2')
            assert status==200 and 'Pagination '+run+'-000' in second and 'Pagination '+run+'-100' not in second
            section=second.split('<!-- alerts:start -->',1)[1].split('<!-- alerts:end -->',1)[0]
            assert 'Pagination '+run+'-000' in section and 'No check-in yet' in section
            assert 'href="/?page=1"' in second
            term=('Pagination '+run).lower()
            query=urllib.parse.quote(term,safe='')
            status,filtered,_=web.request('/?q='+query)
            assert status==200 and '<span>Matching devices</span><strong>101</strong>' in filtered
            assert 'Pagination '+run+'-100' in filtered and 'Pagination '+run+'-000' not in filtered
            assert 'page=2&amp;q='+query in filtered, 'Search was not preserved in pagination'
            status,filtered_next,_=web.request('/?page=2&q='+query)
            assert status==200 and 'Pagination '+run+'-000' in filtered_next and 'Pagination '+run+'-100' not in filtered_next
            status,literal,_=web.request('/?q='+urllib.parse.quote('Pagination '+run+'-%',safe=''))
            assert status==200 and 'No devices match this search.' in literal, 'Percent must be a literal, not a wildcard'
            assert web.request('/?q='+('a'*81))[0]==400
            assert api.request('/?q='+query)[0]==303
            assert api.request('/?page=2')[0]==303
            status,alerts,_=web.request('/alerts?page=2')
            assert status==200 and 'Pagination '+run+'-000' in alerts and 'No check-in yet' in alerts, \
                'Fleet alerts did not include the affected device beyond the first page'
            assert api.request('/alerts?page=2')[0]==303
            assert api.request('/alerts/summary')[0]==401
            status,summary_body,_=web.request('/alerts/summary')
            assert status==200
            summary_before=json.loads(summary_body)
            assert set(summary_before)=={'count','fingerprint'} and 'Pagination ' not in summary_body
            assert summary_before['count']>=101 and re.fullmatch(r'[a-f0-9]{64}',summary_before['fingerprint'])
            assert json.loads(web.request('/alerts/summary')[1])==summary_before
            _,_,alert_headers=web.request('/alerts')
            assert "script-src 'self'" in alert_headers['Content-Security-Policy'] and "connect-src 'self'" in alert_headers['Content-Security-Policy']
            _,_,home_headers=web.request('/')
            assert 'script-src' not in home_headers['Content-Security-Policy']
            status,connection,_=web.request('/alerts?page=2&category=connection')
            assert status==200 and 'Pagination '+run+'-000' in connection
            assert '/alerts?page=1&amp;category=connection' in connection
            status,_,redirect_headers=web.request('/alerts?page=999999&category=connection')
            assert status==303 and redirect_headers['Location'].endswith('&category=connection')
            assert web.request('/alerts?category=not-a-category')[0]==400
            assert api.request('/alerts?category=security')[0]==303
            previous_filevault=sql('SELECT require_filevault FROM posture_policy;')
            assert previous_filevault in ('t','f')
            try:
                sql('UPDATE posture_policy SET require_filevault=true;')
                mixed={'protocolVersion':1,'observation':{'compliant':True,'reasons':[]},'repaired':False,
                       'events':[],'error':'inspection failed','clockAheadSeconds':120,
                       'posture':{'macOSVersion':'15.4','hardwareModel':'Mac','fileVault':'disabled','firewall':'enabled'}}
                sql("UPDATE devices SET last_seen=NOW(),observed_at=NOW(),latest_report='"+json.dumps(mixed)+
                    "' WHERE id='"+page_ids[-1]+"';")
                summary_mixed=json.loads(web.request('/alerts/summary')[1])
                assert summary_mixed['count']==summary_before['count']
                assert summary_mixed['fingerprint']!=summary_before['fingerprint'], 'Changed issues with the same count must be detected'
                mixed['clockAheadSeconds']=121
                sql("UPDATE devices SET latest_report='"+json.dumps(mixed)+"' WHERE id='"+page_ids[-1]+"';")
                assert json.loads(web.request('/alerts/summary')[1])==summary_mixed, 'Clock offset changes alone must not trigger a new alert'
                for category,reason in [('security','FileVault is disabled'),('file','Managed-file inspection failed'),
                                        ('clock','Device clock appears at least 121 seconds ahead of server')]:
                    status,view,_=web.request('/alerts?category='+category)
                    assert status==200 and 'Pagination '+run+'-100' in view and reason in view
                    assert 'Pagination '+run+'-000' not in view and 'No check-in yet' not in view
                    assert 'value="'+category+'" selected' in view
                status,connection,_=web.request('/alerts?category=connection')
                assert status==200 and 'Pagination '+run+'-100' not in connection
            finally:
                sql('UPDATE posture_policy SET require_filevault='+('true' if previous_filevault=='t' else 'false')+';')
        finally:
            sql("DELETE FROM devices WHERE id IN ("+','.join("'"+str(uuid.UUID(x))+"'" for x in page_ids)+");")
            device_ids=[item for item in device_ids if item not in page_ids]
        print('PASS: authenticated alert categories filter mixed issues and preserve pagination across the fleet')
        prior_policy=json.loads(sql("SELECT json_build_object('filevault',require_filevault,'firewall',require_firewall,'minimum',minimum_macos_version,'freshness',freshness_seconds)::text FROM posture_policy;"))
        try:
            form={'csrf':csrf,'fileVault':'required','firewall':'optional','minimumMacOSVersion':'15.4.1','freshnessSeconds':'300'}
            assert api.request('/posture-policy',form,origin,form=True)[0]==401
            assert web.request('/posture-policy',dict(form,csrf='wrong'),origin,form=True)[0]==403
            assert web.request('/posture-policy',form,{'Origin':'https://other.invalid'},form=True)[0]==403
            assert web.request('/posture-policy',dict(form,fileVault='invalid'),origin,form=True)[0]==400
            for invalid in ['15..4','15.4beta','1000','0','15.4.1.2']:
                assert web.request('/posture-policy',dict(form,minimumMacOSVersion=invalid),origin,form=True)[0]==400
            for invalid in ['','89','86401','-1','1.5',' 300','999999','abc']:
                assert web.request('/posture-policy',dict(form,freshnessSeconds=invalid),origin,form=True)[0]==400
            for boundary in ['90','86400']:
                assert web.request('/posture-policy',dict(form,freshnessSeconds=boundary),origin,form=True)[0]==303
                assert sql('SELECT freshness_seconds FROM posture_policy;')==boundary
            assert web.request('/posture-policy',form,origin,form=True)[0]==303
            saved=json.loads(sql("SELECT json_build_object('filevault',require_filevault,'firewall',require_firewall,'minimum',minimum_macos_version,'freshness',freshness_seconds)::text FROM posture_policy;"))
            assert saved=={'filevault':True,'firewall':False,'minimum':'15.4.1','freshness':300}
            old_form=dict(form); del old_form['freshnessSeconds']
            assert web.request('/posture-policy',old_form,origin,form=True)[0]==303
            assert sql('SELECT freshness_seconds FROM posture_policy;')=='300', 'Older form changed freshness window'
            _,dashboard,_=web.request('/')
            assert 'Fleet default posture requirements' in dashboard and 'value="required" selected' in dashboard and 'value="15.4.1"' in dashboard and 'value="300"' in dashboard
            fixture_id=str(uuid.uuid4()); device_ids.append(fixture_id)
            fixture_report={'protocolVersion':1,'observation':{'compliant':True,'reasons':[]},'repaired':False,'events':[],
                            'posture':{'macOSVersion':'15.4.1','hardwareModel':'Mac','fileVault':'enabled','firewall':'enabled'}}
            try:
                sql("INSERT INTO devices(id,name,platform_version,token_hash,enrolled_at,last_seen,observed_at,latest_report) VALUES ('"+
                    fixture_id+"','Freshness fixture','macOS','"+digest(fixture_id)+"',NOW(),NOW()-INTERVAL '120 seconds',NOW()-INTERVAL '120 seconds','"+json.dumps(fixture_report)+"');")
                status,detail,_=web.request('/devices/'+fixture_id)
                assert status==200 and '>Compliant</span>' in detail and 'No recent check-in' not in detail
                assert web.request('/posture-policy',dict(form,freshnessSeconds='90'),origin,form=True)[0]==303
                status,detail,_=web.request('/devices/'+fixture_id)
                assert status==200 and 'No recent contact' in detail and 'No recent check-in' in detail
                assert web.request('/posture-policy',form,origin,form=True)[0]==303
                sql("UPDATE devices SET last_seen=NOW(),observed_at=NOW()-INTERVAL '301 seconds' WHERE id='"+fixture_id+"';")
                status,detail,_=web.request('/devices/'+fixture_id)
                assert status==200 and 'Stale observation' in detail and 'Device report is stale' in detail
            finally:
                sql("DELETE FROM devices WHERE id='"+fixture_id+"';"); device_ids.remove(fixture_id)
        finally:
            restore={'csrf':csrf,'fileVault':'required' if prior_policy['filevault'] else 'optional',
                     'firewall':'required' if prior_policy['firewall'] else 'optional',
                     'minimumMacOSVersion':prior_policy['minimum'] or '', 'freshnessSeconds':str(prior_policy['freshness'])}
            assert web.request('/posture-policy',restore,origin,form=True)[0]==303
        print('PASS: administrator posture and freshness settings persist, validate, control contact and observation status, and restore')
        # Older daemons omit event IDs; newer daemons provide a UUID. Verify
        # repeated snapshots and distinct same-content IDs without treating
        # routine no-op checks as durable repair history.
        history_token=create_token('Repair history')
        code,body,_=api.request('/api/v1/enroll',{'token':history_token,'name':'History <Mac>','platformVersion':'macOS'})
        assert code==200
        hist_device=json.loads(body); hist_id=hist_device['deviceID']; device_ids.append(hist_id)
        hist_headers={'Authorization':'Bearer '+hist_device['deviceToken']}
        hist_base={'protocolVersion':1,'observation':{'compliant':True,'reasons':[]},'repaired':False,'events':[]}
        def history_checkin(events):
            request={'batchID':str(uuid.uuid4()),'observedAt':now(),'policy':{'identifier':'managed-file-v1','revision':1},
                     'report':dict(hist_base,events=events)}
            assert api.request('/api/v1/check-ins',request,hist_headers)[0]==200
            return request
        event={'time':'2020-01-01T00:00:00Z','trigger':'timer','outcome':'repaired','details':['permissions <changed>'],
               'before':{'compliant':False,'reasons':['permissions']},'after':{'compliant':True,'reasons':[]}}
        identified=[dict(event,id=str(uuid.uuid4())) for _ in range(2)]
        legacy=dict(event)
        failure={'id':str(uuid.uuid4()),'time':'2020-01-01T00:00:01Z','trigger':'manual','outcome':'error','details':['failed'],
                 'failure':{'stage':'verification','message':'failed','replacementCommitted':True}}
        unchanged=dict(event,outcome='unchanged')
        history_batch=history_checkin(identified+[legacy,failure,unchanged])
        assert api.request('/api/v1/check-ins',history_batch,hist_headers)[0]==200
        history_checkin(identified+[legacy,failure,unchanged])
        assert sql("SELECT count(*) FROM repair_history WHERE device_id='"+hist_id+"';")=='4'
        assert sql("SELECT count(*) FROM repair_history WHERE device_id='"+hist_id+"' AND is_imported;")=='0'
        history_checkin([dict(identified[0],details=['later conflicting content'])])
        assert sql("SELECT count(*) FROM repair_history WHERE device_id='"+hist_id+"' AND event_json LIKE '%later conflicting content%';")=='0'
        history_checkin([]) # A new empty snapshot must not erase retained history.
        stale_event=dict(event,id=str(uuid.uuid4()),details=['late offline event'])
        stale_batch={'batchID':str(uuid.uuid4()),'observedAt':'2000-01-01T00:00:00Z',
                     'policy':{'identifier':'managed-file-v1','revision':1},'report':dict(hist_base,events=[stale_event])}
        assert api.request('/api/v1/check-ins',stale_batch,hist_headers)[0]==200
        assert json.loads(sql("SELECT latest_report FROM devices WHERE id='"+hist_id+"';"))['events']==[], \
            'Older observation overwrote the latest report'
        assert api.request('/devices/'+hist_id+'/activity')[0]==303
        assert api.request('/devices/'+hist_id+'/activity',headers=hist_headers)[0]==303
        code,history,_=web.request('/devices/'+hist_id+'/activity')
        assert code==200 and 'History &lt;Mac&gt;' in history and 'permissions &lt;changed&gt;' in history
        assert 'Replacement already applied' in history and '5 retained repairs and failures' in history and 'late offline event' in history
        assert 'routine' in history.lower() and 'identical events from older services can merge' in history
        isolated_id=str(uuid.uuid4()); device_ids.append(isolated_id)
        try:
            sql("INSERT INTO devices(id,name,platform_version,token_hash,enrolled_at) VALUES ('"+isolated_id+"','Other Mac','macOS','"+digest(isolated_id)+"',NOW());")
            other_history=web.request('/devices/'+isolated_id+'/activity')[1]
            assert 'No repairs or failures received' in other_history and 'late offline event' not in other_history
        finally:
            sql("DELETE FROM devices WHERE id='"+isolated_id+"';"); device_ids.remove(isolated_id)
        oversized=dict(failure,id=str(uuid.uuid4()),details=['x'*17000])
        history_checkin([oversized])
        assert sql("SELECT count(*) FROM repair_history WHERE device_id='"+hist_id+"' AND event_json IS NULL;")=='1'
        assert 'Details were unavailable or exceeded the storage limit' in web.request('/devices/'+hist_id+'/activity')[1]
        for _ in range(5):
            history_checkin([dict(event,id=str(uuid.uuid4())) for _ in range(100)])
        assert sql("SELECT count(*) FROM repair_history WHERE device_id='"+hist_id+"';")=='500'
        assert sql("SELECT count(*) FROM repair_history WHERE device_id='"+hist_id+"' AND event_json IS NULL;")=='0'
        code,page2,_=web.request('/devices/'+hist_id+'/activity?page=2')
        assert code==200 and 'Page 2 of 10' in page2 and '?page=1' in page2 and '?page=3' in page2
        assert web.request('/devices/'+hist_id+'/revoke',{'csrf':csrf},origin,form=True)[0]==303
        assert web.request('/devices/'+hist_id+'/delete',{'csrf':csrf,'confirmation':'delete'},origin,form=True)[0]==303
        assert sql("SELECT count(*) FROM repair_history WHERE device_id='"+hist_id+"';")=='0'
        device_ids.remove(hist_id)
        print('PASS: durable repair history deduplicates retries and legacy snapshots, retains 500, bounds detail, and cascades on deletion')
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
        report={'protocolVersion':1,'observation':{'compliant':True,'reasons':[]},'repaired':False,'events':[],
                'posture':{'macOSVersion':'15.4','hardwareModel':'MacBookPro18,3','fileVault':'enabled','firewall':'enabled'}}
        batch={'batchID':str(uuid.uuid4()),'observedAt':now(),'policy':{'identifier':'managed-file-v1','revision':1},'report':report}
        assert api.request('/api/v1/check-ins',batch)[0]==401
        for _ in range(2): assert api.request('/api/v1/check-ins',batch,headers)[0]==200
        assert sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+enrolled['deviceID']+"' AND batch_id='"+batch['batchID']+"';")=='1'
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            assert all(x[0]==200 for x in pool.map(lambda _: Web().request('/api/v1/check-ins',batch,headers),range(2)))
        assert sql("SELECT count(*) FROM pg_indexes WHERE indexname='check_in_receipts_device_received_idx';")=='1'
        other_id=str(uuid.uuid4()); device_ids.append(other_id)
        sql("INSERT INTO devices (id,name,platform_version,token_hash,enrolled_at) VALUES ('"+other_id+"','Timeline isolation','macOS','"+digest(other_id)+"',NOW());")
        fixture_ids=[str(uuid.uuid4()) for _ in range(30)]
        try:
            rows=["('"+receipt+"','"+enrolled['deviceID']+"','"+str(uuid.uuid4())+"',TIMESTAMPTZ '2001-01-01 00:00:00+00' + INTERVAL '"+str(index)+" seconds')"
                  for index,receipt in enumerate(fixture_ids)]
            rows.append("('"+str(uuid.uuid4())+"','"+other_id+"','"+str(uuid.uuid4())+"',TIMESTAMPTZ '2099-01-01 00:00:00+00')")
            sql("INSERT INTO check_in_receipts(id,device_id,batch_id,received_at) VALUES "+','.join(rows)+";")
            assert api.request('/api/v1/check-ins',batch,headers)[0]==200
            assert sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+enrolled['deviceID']+"';")=='31', \
                'Duplicate retry unexpectedly added or pruned receipts'
            assert api.request('/devices/'+enrolled['deviceID'])[0]==303
            code,detail,_=web.request('/devices/'+enrolled['deviceID']); assert code==200
            section=detail.split('<!-- checkins:start -->',1)[1].split('<!-- checkins:end -->',1)[0]
            times=re.findall(r'<time datetime="([^"]+)">',section)
            assert len(times)==25 and times[1:]==[f'2001-01-01T00:00:{index:02d}.000Z' for index in range(29,5,-1)], \
                'Timeline did not show the newest 25 receipts in order'
            assert '2099-01-01' not in section and enrolled['deviceToken'] not in detail and batch['batchID'] not in detail
            assert 'Retries of the same batch are not separate check-ins' in section and 'observed earlier' in section
        finally:
            sql("DELETE FROM check_in_receipts WHERE id IN ("+','.join("'"+item+"'" for item in fixture_ids)+");")
            sql("DELETE FROM devices WHERE id='"+other_id+"';")
            device_ids.remove(other_id)
        print('PASS: authenticated device timeline shows 25 newest unique receipts in UTC without other devices or credentials')
        latest=json.loads(sql("SELECT latest_report FROM devices WHERE id='"+enrolled['deviceID']+"';"))
        assert latest['postureChanges']==[], 'Duplicate initial check-in created posture history'
        expired_receipt=str(uuid.uuid4())
        sql("INSERT INTO check_in_receipts(id,device_id,batch_id,received_at) VALUES ('"+expired_receipt+"','"+enrolled['deviceID']+"','"+str(uuid.uuid4())+"',TIMESTAMPTZ '2001-01-01 00:00:00+00');")
        changed=dict(batch,batchID=str(uuid.uuid4()),observedAt=now(),report=dict(report,posture=dict(report['posture'],
            macOSVersion='15.5',fileVault='disabled')))
        assert api.request('/api/v1/check-ins',changed,headers)[0]==200
        assert sql("SELECT count(*) FROM check_in_receipts WHERE id='"+expired_receipt+"';")=='0', \
            'A newly accepted batch did not prune expired receipts'
        assert api.request('/api/v1/check-ins',changed,headers)[0]==200
        latest=json.loads(sql("SELECT latest_report FROM devices WHERE id='"+enrolled['deviceID']+"';"))
        changes=latest['postureChanges']
        assert [(x['field'],x['previous'],x['current']) for x in changes]==[
            ('macOS version','15.4','15.5'),('FileVault','enabled','disabled')], 'Retry duplicated posture changes'
        try:
            assert web.request('/posture-policy',{'csrf':csrf,'fileVault':'required','firewall':'optional','minimumMacOSVersion':'15.6'},origin,form=True)[0]==303
            code,alert_page,_=web.request('/')
            alerts=alert_page.split('<!-- alerts:start -->',1)[1].split('<!-- alerts:end -->',1)[0]
            assert code==200 and 'FileVault is disabled' in alerts and 'macOS is below the required version 15.6' in alerts and '&lt;script&gt;' in alerts
            code,detail,_=web.request('/devices/'+enrolled['deviceID'])
            assert code==200 and 'What needs attention' in detail and '&lt;script&gt;' in detail
            assert 'FileVault is disabled' in detail and 'Review FileVault settings on the Mac' in detail
            assert 'macOS is below the required version 15.6' in detail and 'plan an update for this Mac' in detail
            assert '<script>alert(1)</script>' not in detail
        finally:
            assert web.request('/posture-policy',restore,origin,form=True)[0]==303
        stale=dict(batch,batchID=str(uuid.uuid4()),observedAt='2000-01-01T00:00:00Z',
                   report=dict(report,posture=dict(report['posture'],fileVault='disabled')))
        assert api.request('/api/v1/check-ins',stale,headers)[0]==200
        latest=json.loads(sql("SELECT latest_report FROM devices WHERE id='"+enrolled['deviceID']+"';"))
        assert latest['posture']['macOSVersion']=='15.5' and len(latest['postureChanges'])==2, \
            'Older check-in overwrote newer posture or history'
        # A missing observation must remain visibly unknown, but it must not
        # erase the last known values used for the next comparison. Supplying
        # forged comparison/history fields must not change server-owned history.
        forged=dict(report['posture'],hardwareModel='ForgedMac',macOSVersion='99')
        missing=dict(batch,batchID=str(uuid.uuid4()),observedAt=now(),
                     report=dict(report,posture=None,lastKnownPosture=forged,postureChanges=[]))
        assert api.request('/api/v1/check-ins',missing,headers)[0]==200
        latest=json.loads(sql("SELECT latest_report FROM devices WHERE id='"+enrolled['deviceID']+"';"))
        assert latest.get('posture') is None and latest['lastKnownPosture']['macOSVersion']=='15.5'
        assert len(latest['postureChanges'])==2, 'Missing report erased history or accepted forged history'
        _,missing_page,_=web.request('/devices/'+enrolled['deviceID'])
        assert 'Waiting for a check-in from an agent that reports posture.' in missing_page
        recovered_posture=dict(report['posture'],macOSVersion='15.6',hardwareModel='MacBookPro19,1',fileVault='disabled')
        recovered=dict(batch,batchID=str(uuid.uuid4()),observedAt=now(),
                       report=dict(report,posture=recovered_posture,lastKnownPosture=forged,postureChanges=[]))
        assert api.request('/api/v1/check-ins',recovered,headers)[0]==200
        assert api.request('/api/v1/check-ins',recovered,headers)[0]==200
        latest=json.loads(sql("SELECT latest_report FROM devices WHERE id='"+enrolled['deviceID']+"';"))
        assert latest['posture']==recovered_posture and latest['lastKnownPosture']==recovered_posture
        assert [(x['field'],x['previous'],x['current']) for x in latest['postureChanges'][-2:]]==[
            ('macOS version','15.5','15.6'),('Hardware model','MacBookPro18,3','MacBookPro19,1')]
        assert len(latest['postureChanges'])==4, 'Recovered retry duplicated changes'
        print('PASS: missing posture stays unknown, retains last known values and rejects forged history; recovery records changes once')
        base_time=datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=1)
        for index in range(101):
            posture=dict(recovered_posture,macOSVersion='15.'+str(index+7))
            item=dict(batch,batchID=str(uuid.uuid4()),
                      observedAt=(base_time+datetime.timedelta(seconds=index)).isoformat().replace('+00:00','Z'),
                      report=dict(report,posture=posture))
            assert api.request('/api/v1/check-ins',item,headers)[0]==200
        latest=json.loads(sql("SELECT latest_report FROM devices WHERE id='"+enrolled['deviceID']+"';"))
        changes=latest['postureChanges']
        assert len(changes)==100 and changes[0]['current']=='15.8' and changes[-1]['current']=='15.107', \
            'Posture history did not retain the newest 100 changes'
        print('PASS: Postgres-backed posture history deduplicates retries, rejects stale observations, and retains the newest 100 changes')
        # A clock ahead of the server must not extend freshness beyond receipt.
        ahead=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=120)).isoformat().replace('+00:00','Z')
        future=dict(batch,batchID=str(uuid.uuid4()),observedAt=ahead,
                    report=dict(report,clockAheadSeconds=-100,posture=dict(recovered_posture,macOSVersion='16.1')))
        assert api.request('/api/v1/check-ins',future,headers)[0]==200
        snapshot=json.loads(sql("SELECT json_build_object('bounded', observed_at <= last_seen, 'report', latest_report)::text FROM devices WHERE id='"+enrolled['deviceID']+"';"))
        saved=json.loads(snapshot['report'])
        assert snapshot['bounded'] and saved['posture']['macOSVersion']=='16.1'
        assert 60 < saved['clockAheadSeconds'] <= 120, 'Clock warning was missing or trusted device input'
        _,alert_page,_=web.request('/')
        assert 'Device clock appears at least' in alert_page and 'Clock mismatch' in alert_page
        _,detail,_=web.request('/devices/'+enrolled['deviceID'])
        assert 'Check the Mac’s date and time' in detail
        # Simulate data stored by an older server, then correct the device clock.
        sql("UPDATE devices SET observed_at=NOW()+INTERVAL '2 minutes' WHERE id='"+enrolled['deviceID']+"';")
        corrected=dict(batch,batchID=str(uuid.uuid4()),observedAt=now(),
                       report=dict(report,clockAheadSeconds=999,posture=dict(recovered_posture,macOSVersion='16.2')))
        assert api.request('/api/v1/check-ins',corrected,headers)[0]==200
        snapshot=json.loads(sql("SELECT json_build_object('bounded', observed_at <= last_seen, 'report', latest_report)::text FROM devices WHERE id='"+enrolled['deviceID']+"';"))
        saved=json.loads(snapshot['report'])
        assert snapshot['bounded'] and saved['posture']['macOSVersion']=='16.2' and saved.get('clockAheadSeconds') is None
        _,detail,_=web.request('/devices/'+enrolled['deviceID'])
        assert 'Check the Mac’s date and time' not in detail
        too_far=dict(future,batchID=str(uuid.uuid4()),observedAt=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=600)).isoformat().replace('+00:00','Z'))
        code,ack,_=api.request('/api/v1/check-ins',too_far,headers)
        assert code==200, f'Future-dated queued check-in was not acknowledged: HTTP {code}'
        assert json.loads(ack)['batchID'].lower()==too_far['batchID'].lower()
        snapshot=json.loads(sql("SELECT json_build_object('bounded', observed_at <= last_seen, 'report', latest_report)::text FROM devices WHERE id='"+enrolled['deviceID']+"';"))
        assert snapshot['bounded'] and json.loads(snapshot['report'])['clockAheadSeconds'] > 300
        assert api.request('/api/v1/check-ins',too_far,headers)[0]==200
        assert sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+enrolled['deviceID']+"' AND batch_id='"+too_far['batchID']+"';")=='1'
        print('PASS: future device timestamps are bounded by receipt, legacy future timestamps recover, and large clock skew is acknowledged once and flagged')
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
        device_path='/devices/'+enrolled['deviceID']
        delete_path=device_path+'/delete'
        delete_form={'csrf':csrf,'confirmation':'delete'}
        assert api.request(delete_path)[0]==303
        assert api.request(delete_path,delete_form,origin,form=True)[0]==401
        assert web.request(delete_path)[0]==409
        assert web.request(delete_path,delete_form,origin,form=True)[0]==409
        assert sql("SELECT count(*) FROM devices WHERE id='"+enrolled['deviceID']+"';")=='1'
        assert web.request('/devices/'+enrolled['deviceID']+'/revoke',{'csrf':'wrong'},origin,form=True)[0]==403
        assert web.request('/devices/'+enrolled['deviceID']+'/revoke',{'csrf':csrf},origin,form=True)[0]==303
        assert api.request('/api/v1/check-ins',batch,headers)[0]==401
        code,confirm,_=web.request(delete_path)
        assert code==200 and '&lt;script&gt;' in confirm and '<script>' not in confirm
        assert 'Permanently delete device' in confirm and 'backups' in confirm and 'local credential' in confirm
        assert web.request(delete_path,dict(delete_form,csrf='wrong'),origin,form=True)[0]==403
        assert web.request(delete_path,delete_form,{'Origin':'https://other.invalid'},form=True)[0]==403
        assert web.request(delete_path,dict(delete_form,confirmation='no'),origin,form=True)[0]==400
        assert int(sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+enrolled['deviceID']+"';")) > 0
        sentinel=str(uuid.uuid4()); device_ids.append(sentinel)
        sql("INSERT INTO devices (id,name,platform_version,token_hash,enrolled_at) VALUES ('"+sentinel+"','Deletion sentinel','macOS','"+digest(sentinel)+"',NOW());")
        assert web.request(delete_path,delete_form,origin,form=True)[0]==303
        assert sql("SELECT count(*) FROM devices WHERE id='"+enrolled['deviceID']+"';")=='0'
        assert sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+enrolled['deviceID']+"';")=='0'
        assert sql("SELECT count(*) FROM devices WHERE id='"+sentinel+"';")=='1'
        assert web.request(device_path)[0]==404 and web.request(delete_path,delete_form,origin,form=True)[0]==404
        print('PASS: only revoked devices can be deleted after authenticated CSRF-protected confirmation; receipts cascade and other devices remain')
        print('PASS: admin login/cookies/CSRF/origin, HTML escaping, concurrent single-use enrollment, expiry, token hashes, idempotency, policy limits, revocation')
        # Exercise the real CLI/XPC, local enforcement, and outbound network helper.
        subprocess.run([str(ROOT/'scripts/build.sh')],check=True,stdout=subprocess.DEVNULL)
        state=agentroot/'state';state.mkdir(mode=0o700)
        def pin(binary):
            text=subprocess.run(['/usr/bin/codesign','-dvvvv',str(binary)],capture_output=True,text=True,check=True).stderr
            return 'cdhash H"'+re.search(r'^CDHash=([a-f0-9]{40})$',text,re.M).group(1)+'"'
        cli=ROOT/'.stage/bin/macstate'; daemon=agentroot/'macstated'
        shutil.copy2(ROOT/'.stage/bin/macstated',daemon)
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
        empty_system=agentroot/'empty-system-sync'
        denied=agentroot/'wrong-system-user'
        result=helper(['scheduled','--directory',str(denied),'--expected-uid',str(os.getuid()+1)],success=False)
        assert 'does not match' in result.stderr and not denied.exists()
        helper(['scheduled','--directory',str(empty_system),'--expected-uid',str(os.getuid())])
        assert not (empty_system/'status.json').exists(), 'Unenrolled system job created status'
        unsupported_token=create_token('Integration old server capability')
        unsupported_dir=agentroot/'unsupported-enrollment'
        with EnrollmentLossProxy(supports=False) as proxy:
            payload=dict(serverURL=proxy.origin,token=unsupported_token,name='Unsupported server',
                         cliPath=str(cli),configPath=str(config))
            helper(['enroll','--directory',str(unsupported_dir)],json.dumps(payload),success=False)
            assert (unsupported_dir/'enrollment.json').exists()
            with proxy.lock: assert not proxy.records and not proxy.errors
            assert sql("SELECT count(*) FROM enrollment_tokens WHERE token_hash='"+digest(unsupported_token)+"' AND consumed_at IS NULL;")=='1'
        helper(['forget','--directory',str(unsupported_dir)])
        assert not (unsupported_dir/'enrollment.json').exists()
        lost_token=create_token('Integration lost enrollment response')
        lost_dir=agentroot/'lost-enrollment'
        with EnrollmentLossProxy() as proxy:
            payload=dict(serverURL=proxy.origin,token=lost_token,name='Enrollment retry '+run,
                         cliPath=str(cli),configPath=str(config))
            helper(['enroll','--directory',str(lost_dir)],json.dumps(payload),success=False)
            saved=(lost_dir/'enrollment.json').read_bytes()
            assert stat.S_IMODE((lost_dir/'enrollment.json').stat().st_mode)==0o600
            assert not (lost_dir/'credential.json').exists()
            pending_enrollment=json.loads(saved); request=pending_enrollment['request']
            with proxy.lock:
                committed=list(proxy.records)
                assert committed and not proxy.errors and all(item[2] for item in committed)
            device_id=sql("SELECT device_id FROM enrollment_tokens WHERE token_hash='"+digest(lost_token)+"';")
            device_ids.append(device_id)
            assert all(json.loads(body)==request and ack['deviceID'].lower()==device_id for body,ack,_ in committed)
            assert sql("SELECT count(*) FROM devices WHERE id='"+device_id+"';")=='1'
            assert sql("SELECT token_hash FROM devices WHERE id='"+device_id+"';")==digest(request['deviceToken'])
            wrong='0'*64 if request['deviceToken']!='0'*64 else '1'*64
            assert api.request('/api/v1/enroll',dict(request,deviceToken=wrong))[0]==401
            # Expiration prevents new enrollments but must not strand a
            # previously committed response that the agent never received.
            sql("UPDATE enrollment_tokens SET expires_at=NOW()-INTERVAL '1 hour' WHERE token_hash='"+digest(lost_token)+"';")
            with proxy.lock: proxy.drop=False
            helper(['resume-enrollment','--directory',str(lost_dir)])
            with proxy.lock:
                retries=proxy.records[len(committed):]
                assert retries and not proxy.errors and all(json.loads(item[0])==request and not item[2] for item in retries)
            credential=json.loads((lost_dir/'credential.json').read_text())
            assert credential['deviceID'].lower()==device_id and 'deviceToken' not in credential, \
                'Device token must remain in Keychain instead of the metadata file'
            assert not (lost_dir/'enrollment.json').exists() and (lost_dir/'status.json').exists()
            assert sql("SELECT count(*) FROM devices WHERE token_hash='"+digest(request['deviceToken'])+"';")=='1'
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                repeated=list(pool.map(lambda _: Web().request('/api/v1/enroll',request),range(2)))
            assert all(code==200 and json.loads(body)['deviceID'].lower()==device_id for code,body,_ in repeated)
            assert sql("SELECT count(*) FROM devices WHERE token_hash='"+digest(request['deviceToken'])+"';")=='1'
            # Crash after credential commit, before status/cleanup: resume locally.
            (lost_dir/'enrollment.json').write_bytes(saved); os.chmod(lost_dir/'enrollment.json',0o600)
            (lost_dir/'status.json').unlink()
            with proxy.lock: previous_count=len(proxy.records)
            helper(['resume-enrollment','--directory',str(lost_dir)])
            with proxy.lock: assert len(proxy.records)==previous_count
            assert (lost_dir/'status.json').exists() and not (lost_dir/'enrollment.json').exists()
            assert web.request('/devices/'+device_id+'/revoke',{'csrf':csrf},origin,form=True)[0]==303
            assert api.request('/api/v1/enroll',request)[0]==401, 'Revoked device enrollment was replayed'
        print('PASS: lost enrollment response resumes the same device; wrong credential and revoked-device retries fail; old servers do not consume tokens')
        syncdir=agentroot/'sync'
        token=create_token('Integration real agent')
        helper(['enroll','--directory',str(syncdir)],json.dumps(dict(serverURL=BASE,token=token,name='Integration real agent '+run,
            cliPath=str(cli),configPath=str(config))))
        credential_file=syncdir/'credential.json'; credential=json.loads(credential_file.read_text());device_ids.append(credential['deviceID'])
        assert stat.S_IMODE(credential_file.stat().st_mode)==0o600
        helper(['once','--directory',str(syncdir)])
        status_file=syncdir/'status.json'
        recent_status=json.loads(status_file.read_text()); recent_status['checkInSeconds']=300
        status_file.write_text(json.dumps(recent_status))
        status_before=status_file.read_bytes()
        receipts_before=sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+credential['deviceID']+"';")
        helper(['scheduled','--directory',str(syncdir)])
        assert status_file.read_bytes()==status_before
        assert sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+credential['deviceID']+"';")==receipts_before, \
            'Scheduled job sent before the acknowledged interval'
        # Exercise the same short-lived launchd pattern in an isolated user
        # domain. This does not establish behavior after a real logout.
        # Reuse the enrolled state directory: the device token is intentionally
        # keyed by this exact directory path in the login Keychain.
        fixture=syncdir
        fixture_status=json.loads(status_before); fixture_status['checkInSeconds']=300
        (fixture/'status.json').write_text(json.dumps(fixture_status)); os.chmod(fixture/'status.json',0o600)
        scheduled_name='dev.macstate.scheduled-test.'+run
        scheduled_job=f'gui/{os.getuid()}/'+scheduled_name
        scheduled_plist=agentroot/'scheduled.plist'
        # LaunchAgents on macOS can block while dyld checks a helper under
        # Documents, where launchd has no interactive Files & Folders grant.
        # Exercise the installed layout from the private Application Support
        # fixture instead of launching directly from this checkout.
        scheduled_helper=agentroot/'scheduled-helper'
        shutil.copy2(ROOT/'.stage/bin/macstatesync',scheduled_helper)
        os.chmod(scheduled_helper,0o700)
        scheduled_plist.write_bytes(plistlib.dumps(dict(Label=scheduled_name,
            ProgramArguments=[str(scheduled_helper),'scheduled','--directory',str(fixture),
                              '--expected-uid',str(os.getuid())],
            RunAtLoad=True,StartInterval=15)))
        try:
            subprocess.run(['/bin/launchctl','bootstrap',f'gui/{os.getuid()}',str(scheduled_plist)],check=True)
            for _ in range(300):
                info=subprocess.run(['/bin/launchctl','print',scheduled_job],capture_output=True,text=True)
                match=re.search(r'^\s*runs = (\d+)',info.stdout,re.MULTILINE)
                if (info.returncode==0 and match and int(match.group(1))>=1 and
                    re.search(r'^\s*state = not running\s*$',info.stdout,re.MULTILINE) and
                    re.search(r'^\s*last exit code = 0\s*$',info.stdout,re.MULTILINE)): break
                time.sleep(.1)
            else:
                diagnostic='; '.join(line.strip() for line in info.stdout.splitlines()
                    if re.match(r'^\s*(state|runs|last exit code)\s*=',line))
                raise AssertionError('Scheduled launchd fixture did not finish successfully: '+diagnostic)
            binding=json.dumps(dict(cliPath=str(cli),configPath=str(config)))
            for _ in range(50):
                result=subprocess.run([str(ROOT/'.stage/bin/macstatesync'),'rebind','--directory',str(fixture)],
                                      input=binding,text=True,capture_output=True,timeout=10)
                if result.returncode==0: break
                assert 'sync is busy' in result.stderr.lower(), \
                    'Unexpected scheduled-state rebind failure: '+result.stderr
                time.sleep(.1)
            else: raise AssertionError('Scheduled process did not release its private-store lock')
            assert sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+credential['deviceID']+"';")==receipts_before
            # Make the fixture due and ask launchd to run it again. This
            # checks an actual server receipt, not just a successful exit.
            due_status=json.loads((fixture/'status.json').read_text())
            due_status['lastCheckIn']='2000-01-01T00:00:00Z'
            (fixture/'status.json').write_text(json.dumps(due_status))
            info=subprocess.run(['/bin/launchctl','print',scheduled_job],capture_output=True,text=True,check=True)
            previous_runs=int(re.search(r'^\s*runs = (\d+)',info.stdout,re.MULTILINE).group(1))
            subprocess.run(['/bin/launchctl','kickstart','-k',scheduled_job],check=True)
            for _ in range(300):
                info=subprocess.run(['/bin/launchctl','print',scheduled_job],capture_output=True,text=True)
                match=re.search(r'^\s*runs = (\d+)',info.stdout,re.MULTILINE)
                if (info.returncode==0 and match and int(match.group(1))>previous_runs and
                    re.search(r'^\s*state = not running\s*$',info.stdout,re.MULTILINE) and
                    re.search(r'^\s*last exit code = 0\s*$',info.stdout,re.MULTILINE)): break
                time.sleep(.1)
            else:
                diagnostic='; '.join(line.strip() for line in info.stdout.splitlines()
                    if re.match(r'^\s*(state|runs|last exit code)\s*=',line))
                raise AssertionError('Due scheduled launchd fixture did not finish successfully: '+diagnostic)
            assert int(sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+credential['deviceID']+"';"))==int(receipts_before)+1, \
                'Due launchd job did not produce exactly one accepted check-in'
            assert not (fixture/'pending.json').exists(), 'Due launchd job left an unacknowledged batch'
            receipts_before=str(int(receipts_before)+1)
            print('PASS: due user-domain launchd job completed a check-in and cleared its pending batch')
        finally:
            subprocess.run(['/bin/launchctl','bootout',scheduled_job],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        old_status=json.loads(status_before); old_status['lastCheckIn']='2000-01-01T00:00:00Z'; old_status['checkInSeconds']=300
        status_file.write_text(json.dumps(old_status))
        helper(['scheduled','--directory',str(syncdir)])
        assert int(sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+credential['deviceID']+"';"))==int(receipts_before)+1
        print('PASS: scheduled reporting skips early runs and checks in once the acknowledged interval is due')
        initial=json.loads(sql("SELECT latest_report FROM devices WHERE id='"+credential['deviceID']+"';"))
        assert initial['observation']['compliant']
        version_source=(ROOT/'Sources/MacStateProtocol/FleetProtocol.swift').read_text()
        version_match=re.search(r'public static let current = "([^"]+)"',version_source)
        assert version_match, 'Could not find the source agent version'
        assert initial.get('agentVersion')==version_match.group(1), \
            'Real agent check-in did not persist the current agent version'
        posture=initial['posture']
        def system_output(command):
            result=subprocess.run(command,env={'LC_ALL':'C','PATH':'/usr/bin:/bin:/usr/sbin:/sbin'},
                                  capture_output=True,text=True,timeout=8)
            return result.stdout.strip() if result.returncode==0 else ''
        model=system_output(['/usr/sbin/sysctl','-n','hw.model'])
        encryption=system_output(['/usr/bin/fdesetup','status']).lower()
        firewall=system_output(['/usr/libexec/ApplicationFirewall/socketfilterfw','--getglobalstate']).lower()
        expected_encryption=('inProgress' if 'encryption in progress' in encryption or 'decryption in progress' in encryption
                             else 'enabled' if 'filevault is on' in encryption else 'disabled' if 'filevault is off' in encryption else 'unknown')
        expected_firewall=('enabled' if 'firewall is enabled' in firewall else
                           'disabled' if 'firewall is disabled' in firewall else 'unknown')
        assert posture['hardwareModel']==(model if model and len(model.encode())<=64 else 'Unknown')
        assert posture['fileVault']==expected_encryption and posture['firewall']==expected_firewall
        assert re.fullmatch(r'\d+\.\d+\.\d+',posture['macOSVersion'])
        print('PASS: agent check-in reports system model, macOS version, FileVault and firewall status')
        approved=credential_file.read_bytes()
        try:
            credential_file.write_text(json.dumps(dict(credential,cliPath='/usr/bin/false',configPath=None)))
            helper(['once','--directory',str(syncdir)])
            failed=json.loads(sql("SELECT latest_report FROM devices WHERE id='"+credential['deviceID']+"';"))
            assert failed['error']=='Local policy service is unavailable' and failed.get('observation') is None
            assert failed['posture']['macOSVersion']==posture['macOSVersion']
        finally:
            credential_file.write_bytes(approved)
        helper(['once','--directory',str(syncdir)])
        recovered=json.loads(sql("SELECT latest_report FROM devices WHERE id='"+credential['deviceID']+"';"))
        assert recovered['observation']['compliant'] and recovered.get('error') is None
        print('PASS: local policy CLI failure is reported while posture still uploads; next check-in recovers')
        test_lost_acknowledgment(syncdir,credential_file,credential)
        test_bounded_acknowledgment(syncdir,credential_file,credential)
        test_mismatched_acknowledgment(syncdir,credential_file,credential)
        test_unsupported_policy_acknowledgment(syncdir,credential_file,credential)
        test_invalid_interval_acknowledgment(syncdir,credential_file,credential)
        test_boundary_interval_acknowledgments(syncdir,credential_file,credential)
        # A failed request leaves one durable batch, reused rather than regenerated.
        approved=credential_file.read_text(); credential['serverURL']='http://127.0.0.1:1'
        credential_file.write_text(json.dumps(credential))
        helper(['once','--directory',str(syncdir)],success=False)
        assert json.loads((syncdir/'status.json').read_text())['checkInSeconds']==300, 'Failed check-in lost the last acknowledged interval'
        pending=(syncdir/'pending.json').read_bytes()
        helper(['once','--directory',str(syncdir)],success=False)
        assert (syncdir/'pending.json').read_bytes()==pending
        helper(['scheduled','--directory',str(syncdir)],success=False)
        backoff_status=json.loads((syncdir/'status.json').read_text())
        assert backoff_status['consecutiveFailures']==1 and backoff_status['retryAfter']
        backoff_status['retryAfter']=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=120)).replace(microsecond=0).isoformat().replace('+00:00','Z')
        (syncdir/'status.json').write_text(json.dumps(backoff_status))
        backoff=(syncdir/'status.json').read_bytes()
        helper(['scheduled','--directory',str(syncdir)])
        assert (syncdir/'status.json').read_bytes()==backoff and (syncdir/'pending.json').read_bytes()==pending, \
            'Scheduled retry did not honor its persisted backoff'
        replacement_token=create_token('Integration re-enrollment guard')
        replacement_input=json.dumps(dict(serverURL=BASE,token=replacement_token,name='Must not replace',
                                          cliPath=str(cli),configPath=str(config)))
        credential_before=credential_file.read_bytes(); status_before=(syncdir/'status.json').read_bytes()
        result=helper(['enroll','--directory',str(syncdir)],replacement_input,success=False)
        assert 'Existing fleet state found' in result.stderr
        assert credential_file.read_bytes()==credential_before and (syncdir/'status.json').read_bytes()==status_before
        assert (syncdir/'pending.json').read_bytes()==pending
        assert sql("SELECT count(*) FROM enrollment_tokens WHERE token_hash='"+digest(replacement_token)+"' AND consumed_at IS NULL;")=='1'
        orphan=agentroot/'orphan-sync'; orphan.mkdir(mode=0o700)
        (orphan/'status.json').write_text('{}'); os.chmod(orphan/'status.json',0o600)
        result=helper(['enroll','--directory',str(orphan)],replacement_input,success=False)
        assert 'Existing fleet state found' in result.stderr and (orphan/'status.json').read_text()=='{}'
        assert sql("SELECT count(*) FROM enrollment_tokens WHERE token_hash='"+digest(replacement_token)+"' AND consumed_at IS NULL;")=='1'
        print('PASS: re-enrollment refuses existing and partial state without consuming the token or changing the queued batch')
        os.chmod(state/'managed.json',0o644); time.sleep(4)
        assert stat.S_IMODE((state/'managed.json').stat().st_mode)==0o600, 'Offline enforcement stopped'
        credential_file.write_text(approved)
        recent=json.loads((syncdir/'status.json').read_text())
        recent['lastCheckIn']=datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00','Z')
        recent['checkInSeconds']=300
        recent['retryAfter']='2000-01-01T00:00:00Z'
        (syncdir/'status.json').write_text(json.dumps(recent))
        helper(['scheduled','--directory',str(syncdir)]);assert not (syncdir/'pending.json').exists()
        assert json.loads((syncdir/'status.json').read_text()).get('consecutiveFailures') is None
        assert sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+credential['deviceID']+
                   "' AND batch_id='"+str(uuid.UUID(json.loads(pending)['batchID']))+"';")=='1'
        print('PASS: scheduled failure persists backoff; a due queued batch retries and clears after acknowledgment')
        helper(['once','--directory',str(syncdir)])
        latest=json.loads(sql("SELECT latest_report FROM devices WHERE id='"+credential['deviceID']+"';"))
        assert any(e['trigger']=='timer' and e['outcome']=='repaired' and e['before']['metadata']['mode']=='0644' for e in latest['events'])
        # Simulate a queued snapshot made while the Mac clock was far ahead.
        # The real agent must retry and clear that same pending batch after the
        # server accepts it, rather than becoming stuck after the clock is fixed.
        approved_bytes=credential_file.read_bytes()
        try:
            disconnected=dict(json.loads(approved_bytes),serverURL='http://127.0.0.1:1')
            credential_file.write_text(json.dumps(disconnected))
            helper(['once','--directory',str(syncdir)],success=False)
            pending_path=syncdir/'pending.json'
            queued=json.loads(pending_path.read_bytes())
            queued['observedAt']=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=600)).isoformat().replace('+00:00','Z')
            pending_path.write_text(json.dumps(queued))
            queued_bytes=pending_path.read_bytes()
            credential_file.write_bytes(approved_bytes)
            helper(['once','--directory',str(syncdir)])
            assert not pending_path.exists(), 'Acknowledged future-dated pending batch was not cleared'
            receipt_count=sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+credential['deviceID']+"' AND batch_id='"+str(uuid.UUID(queued['batchID']))+"';")
            assert receipt_count=='1' and json.loads(queued_bytes)['batchID']==queued['batchID']
            saved=json.loads(sql("SELECT latest_report FROM devices WHERE id='"+credential['deviceID']+"';"))
            assert saved['clockAheadSeconds'] > 300, 'Accepted future-dated report did not warn about clock skew'
        finally:
            credential_file.write_bytes(approved_bytes)
        print('PASS: real agent clears the same future-dated pending batch after a matching acknowledgment')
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
        shutil.rmtree(agentroot)
if __name__=='__main__': main()
