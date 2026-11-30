#!/usr/bin/env python3
"""Enroll the already running GUI demo using this local server's dev admin account."""
import argparse, http.cookiejar, json, os, pathlib, plistlib, re, subprocess, time, urllib.error, urllib.parse, urllib.request
root=pathlib.Path(__file__).resolve().parent.parent
p=argparse.ArgumentParser();p.add_argument('--name',default='Development Mac');args=p.parse_args()
runtime=json.loads((root/'.local/runtime.json').read_text()); base=runtime['PUBLIC_ORIGIN']
demo=pathlib.Path.home()/'Library/Application Support/MacStateDemo'
if (demo/'control-plane/credential.json').exists():
    raise SystemExit('This demo is already enrolled. Use Reconnect in the app, or Disconnect before enrolling a new identity.')
config=json.loads((demo/'config.json').read_text())
job=plistlib.loads((demo/(config['serviceName']+'.plist')).read_bytes())
cli=pathlib.Path(job['ProgramArguments'][0]).parent/'macstate'
subprocess.run(['/usr/bin/codesign','--verify','--strict','-R','='+config['clientRequirement'],str(cli)],check=True)
sync=root/'.build/XcodeApp/Build/Products/Debug/MacState.app/Contents/Helpers/macstatesync'
if not sync.exists(): raise SystemExit('Build MacState.xcodeproj first.')
jar=http.cookiejar.CookieJar(); opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
def request(path,fields=None):
    body=urllib.parse.urlencode(fields).encode() if fields is not None else None
    req=urllib.request.Request(base+path,data=body,headers={'Origin':base})
    with opener.open(req,timeout=30) as response: return response.read().decode()
login=request('/login'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',login).group(1)
dashboard=request('/login',dict(email=runtime['ADMIN_EMAIL'],password=runtime['ADMIN_PASSWORD'],csrf=csrf))
csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',dashboard).group(1)
page=request('/enrollments',dict(label=args.name,csrf=csrf))
token=re.search(r'id="enrollment-token">([a-f0-9]{64})</code>',page).group(1)
directory=demo/'control-plane'; name=config['serviceName']+'.sync'; domain=f'gui/{os.getuid()}'
subprocess.run(['/bin/launchctl','bootout',domain+'/'+name],capture_output=True)
for _ in range(50):
    if subprocess.run(['/bin/launchctl','print',domain+'/'+name],capture_output=True).returncode: break
    time.sleep(.2)
payload=dict(serverURL=base,token=token,name=args.name,cliPath=str(cli),configPath=str(demo/'config.json'))
result=subprocess.run([str(sync),'enroll','--directory',str(directory)],input=json.dumps(payload),capture_output=True,text=True,timeout=45)
if result.returncode: raise SystemExit(result.stderr)
status=json.loads(result.stdout)
plist=directory/(name+'.plist')
plist.write_bytes(plistlib.dumps(dict(Label=name,ProgramArguments=[str(sync),'run','--directory',str(directory)],
                                    RunAtLoad=True,KeepAlive=True,ThrottleInterval=10,ProcessType='Background')))
os.chmod(plist,0o600)
subprocess.run(['/bin/launchctl','bootstrap',domain,str(plist)],check=True)
for _ in range(45):
    try: state=json.loads((directory/'status.json').read_text())
    except Exception: state={}
    if state.get('lastCheckIn'):
        print('Connected '+args.name+' to '+base+'/devices/'+status['deviceID'])
        break
    time.sleep(1)
else: raise SystemExit('Enrolled, but no check-in yet. Inspect Fleet connection in the app.')
request('/logout',dict(csrf=csrf))
