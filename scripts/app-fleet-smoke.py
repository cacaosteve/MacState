#!/usr/bin/env python3
"""Exercise the SwiftUI model's real enrollment/sync lifecycle against the local server."""
import hashlib, importlib.util, json, os, pathlib, re, subprocess, uuid
root=pathlib.Path(__file__).resolve().parent.parent
spec=importlib.util.spec_from_file_location('integration',root/'scripts/server-integration.py')
integration=importlib.util.module_from_spec(spec);spec.loader.exec_module(integration)
web=integration.Web(); runtime=integration.RUNTIME; base=integration.BASE
_,login,_=web.request('/login'); csrf=integration.field(login)
code,_,_=web.request('/login',dict(email=runtime['ADMIN_EMAIL'],password=runtime['ADMIN_PASSWORD'],csrf=csrf),{'Origin':base},form=True)
assert code==303
_,page,_=web.request('/');csrf=integration.field(page)
name='App fleet smoke '+uuid.uuid4().hex
code,page,_=web.request('/enrollments',dict(label=name,csrf=csrf),{'Origin':base},form=True);assert code==200
token=re.search(r'id="enrollment-token">([a-f0-9]{64})</code>',page).group(1)
input_file=root/'.local'/('app-smoke-'+uuid.uuid4().hex+'.json')
input_file.write_text(json.dumps(dict(serverURL=base,token=token,name=name)));input_file.chmod(0o600)
try:
    env=dict(os.environ,MACSTATE_SMOKE_FLEET_INPUT=str(input_file))
    subprocess.run([str(root/'scripts/app-smoke-test.sh')],env=env,check=True)
    count=integration.sql("SELECT count(*) FROM devices WHERE name='"+name+"' AND latest_report IS NOT NULL;")
    assert count=='1','App model did not create a reporting device'
finally:
    input_file.unlink(missing_ok=True)
    integration.sql("DELETE FROM devices WHERE name='"+name+"';")
    integration.sql("DELETE FROM enrollment_tokens WHERE token_hash='"+hashlib.sha256(token.encode()).hexdigest()+"';")
    web.request('/logout',dict(csrf=csrf),{'Origin':base},form=True)
