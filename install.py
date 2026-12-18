#!/usr/bin/python3 -I
"""LeNav Linux installer. Run with python3 -I install.py --check first."""
import argparse, hashlib, io, json, os, platform, re, secrets, shutil, socket
import subprocess, sys, tempfile, time, urllib.request, zipfile
from pathlib import Path

os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
KEY = '19d154421250dce0a903ebde3450786f55bd49c2caebd426ad98327bc92aafea'
APP = Path('/opt/lenav')
DATA = Path('/var/lib/lenav')
CONF = Path('/etc/lenav')
UNIT = Path('/etc/systemd/system/lenav.service')
CLI = Path('/usr/local/bin/lenav')
BIN = APP / 'lenav'
ENV = CONF / 'lenav.env'
LIMIT = 64 << 20
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
except ImportError:
    Ed25519PublicKey = None
SERVICE = """[Unit]
Description=LeNav
After=network.target
[Service]
User=lenav
Group=lenav
WorkingDirectory=/opt/lenav
ExecStart=/opt/lenav/lenav
EnvironmentFile=/etc/lenav/lenav.env
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
Restart=on-failure
[Install]
WantedBy=multi-user.target
"""

def require(ok, message):
    if not ok:
        raise ValueError(message)

def run(*args):
    subprocess.run(args, check=True)

def available(port):
    try:
        with socket.socket() as s:
            s.bind(('127.0.0.1', port))
        return True
    except OSError:
        return False

def port_for(port):
    if port is not None:
        require(1024 <= port <= 65535 and available(port), tr('端口不适用或被占用','Port unavailable'))
        return port
    low, high = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
    for _ in range(100):
        candidate = 18000 + secrets.randbelow(14000)
        if not low <= candidate <= high and available(candidate):
            return candidate
    raise ValueError(tr('请用 --port 指定空闲端口','Use --port to choose a free port'))

def unit_state():
    # Some systemd versions return a nonzero exit status for a missing unit.
    result=subprocess.run(['systemctl','show','-p','LoadState','--value','lenav.service'],
                          stdout=subprocess.PIPE,text=True,timeout=10)
    state=result.stdout.strip()
    require(state and (result.returncode==0 or state=='not-found'),
            tr('无法确认服务状态，已停止','Cannot determine service state'))
    return state

def check():
    print(platform.system(), platform.machine(), platform.release())
    require(sys.platform == 'linux' and platform.machine() in ('x86_64','amd64'), tr('目前仅支持 Linux AMD64','Linux AMD64 required'))
    print(tr('内存','Memory'), next((s for s in Path('/proc/meminfo').read_text().splitlines() if s.startswith('MemAvailable:')), tr('未知','Unknown')))
    for p in ('/opt','/var','/etc'):
        print(p, tr('可用 MiB','Free MiB'), shutil.disk_usage(p).free >> 20)
    for p in (APP, DATA, CONF, UNIT, CLI, Path('/etc/lenav.env')):
        if os.path.lexists(p):
            print(tr('已存在','Found'), p)
    for p in ('/usr/local/fastpanel2','/opt/1panel','/www/server/panel','/usr/local/CyberCP','/home/clp'):
        if Path(p).exists():
            print(tr('检测到可选面板目录','Optional panel directory'),p)
    missing = [x for x in ('systemctl','openssl','useradd','getent','runuser','journalctl') if not shutil.which(x) and not (x=='openssl' and Ed25519PublicKey)]
    require(not missing, tr('缺少工具 ','Required tools missing: ')+','.join(missing))
    require(Path('/run/systemd/system').is_dir(), tr('需要 systemd','systemd required'))
    print('lenav.service',unit_state())
    if Ed25519PublicKey:
        print('Ed25519: cryptography')
        return
    openssl = subprocess.check_output(['openssl','version'],text=True).strip()
    print(openssl)
    require(re.match(r'OpenSSL (?:[3-9]|[1-9][0-9]+)\.',openssl),tr('需要 OpenSSL 3 或更高版本','OpenSSL 3 or later required'))

def verify(data):
    require(len(data)<=LIMIT,tr('更新包过大','Package too large'))
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        require(sorted(z.namelist())==['lenav','manifest.json','signature'],tr('更新包结构错误','Invalid archive'))
        for name,limit in [('signature',64),('manifest.json',8192),('lenav',LIMIT)]:
            require(z.getinfo(name).file_size<=limit,tr('文件过大','File too large'))
        manifest=z.read('manifest.json')
        if Ed25519PublicKey:
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(KEY)).verify(z.read('signature'),manifest)
            except InvalidSignature:
                raise ValueError(tr('签名无效','Invalid signature'))
        else:
          with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            (d/'key').write_bytes(bytes.fromhex('302a300506032b6570032100'+KEY))
            (d/'msg').write_bytes(manifest)
            (d/'sig').write_bytes(z.read('signature'))
            run('openssl','pkeyutl','-verify','-pubin','-keyform','DER','-inkey',d/'key','-rawin','-in',d/'msg','-sigfile',d/'sig')
        info=json.loads(manifest)
        binary=z.read('lenav')
        require(info['platform']=='linux-amd64' and info['binary']=='lenav' and hashlib.sha256(binary).hexdigest()==info['sha256'],tr('平台或摘要不符','Platform or checksum mismatch'))
        return info,binary

def version(v):
    m=re.fullmatch(r'v?(\d+)\.(\d+)\.(\d+)(?:-(alpha|beta|rc)(?:\.(\d+))?)?',v)
    require(m,tr('版本格式不支持','Unsupported version'))
    return tuple(map(int,m.groups()[:3]))+(['alpha','beta','rc',None].index(m[4]),int(m[5] or 0))

def fetch(source):
    if source.startswith('https://'):
        import http.client
        for attempt in range(3):
            try:
                with urllib.request.urlopen(source,timeout=40) as f:
                    require(f.url.startswith('https://'),tr('拒绝非 HTTPS 下载','HTTPS required'))
                    data=f.read(LIMIT+1)
                    require(len(data)<=LIMIT,'Download too large')
                    if f.length:
                        raise OSError('Incomplete download')
                    return data
            except (OSError,http.client.HTTPException):
                if attempt==2:
                    raise
                time.sleep(2**attempt)
    require(Path(source).is_file(),tr('请指定一个 ZIP 文件','Choose a ZIP file'))
    with open(source,'rb') as f:
        return f.read(LIMIT+1)

def online(channel,tag):
    base='https://api.github.com/repos/apexbounty/LeNav/releases'
    if tag:
        version(tag)
        tag='v'+tag.lstrip('v')
        releases=[json.loads(fetch(base+'/tags/'+tag))]
    else:
        releases=json.loads(fetch(base+'?per_page=100'))
    choices=[]
    for item in releases:
        name=item.get('tag_name','')
        if item.get('draft') or (tag and name!=tag):
            continue
        try:
            order=version(name)
        except ValueError:
            continue
        if channel=='stable' and (item.get('prerelease') or '-' in name):
            continue
        asset='LeNav-'+name+'-linux-amd64.zip'
        if any(a.get('name')==asset for a in item.get('assets',[])):
            choices.append((order,name,asset))
    require(choices,tr('没有可用版本，请检查渠道或指定 --package','No matching release. Try --package'))
    _,name,asset=max(choices)
    print(tr('正在下载','Downloading'),name)
    return 'https://github.com/apexbounty/LeNav/releases/download/'+name+'/'+asset,name

def show_code():
    code=subprocess.run(['runuser','-u','lenav','--','head','-c','128',DATA/'setup-code'],capture_output=True,timeout=4)
    if code.returncode:
        print(tr('无待用安装码。旧版本请在本机查看服务日志。','No pending setup code. For older builds check the local journal.'))
        return False
    value=code.stdout.decode().strip()
    require(re.fullmatch('[a-zA-Z0-9_-]{6,120}',value),'Invalid setup code')
    print(tr('安装码（请勿分享）','Private setup code'),value)
    return True

def ready(port):
    for _ in range(30):
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=1) as s:
                s.sendall(b'GET /admin/login HTTP/1.0\r\nHost: localhost\r\n\r\n')
                reply = s.makefile('rb').read(8192)
                if (b'LeNav' in reply or b'Location: /admin/setup' in reply) and subprocess.run(['systemctl','is-active','--quiet','lenav']).returncode==0:
                    return
        except OSError:
            pass
        time.sleep(.5)
    raise ValueError(tr('服务未通过登录页检查，请查看 journalctl -u lenav','Service startup failed. See journalctl -u lenav'))

def update(source,expected):
    require(DATA.is_dir() and not DATA.is_symlink() and BIN.is_file() and not BIN.is_symlink(),tr('数据或程序路径异常','Invalid data or program path'))
    require(UNIT.read_text()==SERVICE and CLI.resolve()==Path(__file__).resolve(),tr('只支持本助手创建的服务','Installer-managed service required'))
    port=int(re.search(r'LENAV_ADDR=127.0.0.1:(\d+)',ENV.read_text())[1])
    current=subprocess.check_output(['runuser','-u','lenav','--',BIN,'--version'],text=True).split()[1]
    if source:
        data=fetch(source)
    else:
        # Read the service-owned package without root file access.
        data=subprocess.check_output(['runuser','-u','lenav','--','head','-c',str(LIMIT+1),DATA/'updates/pending.zip'],timeout=30)
    info,binary=verify(data)
    require(not expected or version(expected)==version(info["version"]),"Release mismatch")
    require(version(info['minimum'])<=version(current)<version(info['version']),tr('版本不兼容或无需升级','Incompatible or already up to date'))
    backup=APP/('backup-'+time.strftime('%Y%m%d-%H%M%S'))
    print(current,'→',info['version'],tr('停服后完整备份到','Backup directory'),backup)
    if input(paint(tr('确认升级？','Update?')+' [y/N] ',93)).lower()!='y':
        return
    needed = int(subprocess.check_output(['du','-sb',DATA]).split()[0])+len(binary)+BIN.stat().st_size+(64<<20)
    require(shutil.disk_usage(APP).free>needed,tr('备份可用空间不足','Insufficient backup space'))
    backup.mkdir(mode=0o700)
    shutil.copy2(BIN,backup/'lenav')
    shutil.copy2(ENV,backup/'lenav.env')
    run('systemctl','stop','lenav')
    changed=False
    try:
        run('cp','-a','--',DATA,backup/'data')
        with tempfile.NamedTemporaryFile(dir=APP,delete=False) as f:
            f.write(binary)
        os.chmod(f.name,0o755)
        os.replace(f.name,BIN)
        changed=True
        run('systemctl','start','lenav')
        ready(port)
    except BaseException:
        if changed:
            run('systemctl','stop','lenav')
            shutil.copy2(backup/'lenav',BIN)
            DATA.rename(DATA.with_name('lenav-failed-'+backup.name))
            run('cp','-a','--',backup/'data',DATA)
        run('systemctl','start','lenav')
        raise
    print(tr('升级成功，旧备份已保留','Updated. Backup saved to'),backup)

EN = False
def tr(zh,en):
    return en if EN else zh

def paint(text,code):
    if not sys.stdout.isatty() or 'NO_COLOR' in os.environ or os.getenv('TERM')=='dumb':
        return str(text)
    return f'\033[{code}m{text}\033[0m'

def menu(installed):
    options = [('status','运行状态','Status'),('restart','重启服务','Restart'),('backup','完整备份','Backup'),('update','升级程序','Update'),('uninstall','卸载并保留数据','Uninstall and keep data')] if installed else [('install','自动选择端口安装','Install with automatic port'),('custom','自定义端口安装','Choose port')]
    if installed:
        options.extend([('online','在线升级','Online upgrade'),('code','查看安装码','Setup code'),('renew','重新生成安装码','Renew setup code'),('port','修改端口','Change port'),('password','重设密码','Reset password'),('logs','近期日志','Recent logs')])
    options.append(('check','重新检查环境','Check again'))
    while True:
        for i,(action,zh,en) in enumerate(options,1):
            print(paint(str(i)+'.',96),paint(tr(zh,en),91 if action=='uninstall' else 37))
        print(paint('0.',96),tr('退出','Exit'))
        choice=input(paint(tr('选择操作','Choose action')+' [0] ',93)).strip()
        if not choice or choice=='0':
            return 'exit'
        if choice in [str(i) for i in range(1,len(options)+1)]:
            action=options[int(choice)-1][0]
            if action!='check':
                return action
            check()

def manage(action):
    require(not UNIT.is_symlink() and UNIT.read_text()==SERVICE and CLI.resolve()==Path(__file__).resolve() and not DATA.is_symlink() and not APP.is_symlink() and not CONF.is_symlink(),tr('仅管理本助手安装的服务','Only installer-managed services are supported'))
    if action=='code':
        return show_code()
    if action=='logs':
        for line in subprocess.check_output(['journalctl','-u','lenav','--no-pager','-n','40'],text=True).splitlines():
            if not re.search('安装码|code|password|token|secret|setup',line,re.I):
                print(line)
        return
    config=ENV.read_text()
    port=int(re.search(r'LENAV_ADDR=127.0.0.1:(\d+)',config)[1])
    if action=='renew':
        if show_code() and input(tr('重启并换码？','Restart to renew?')+' [y/N] ').lower()=='y':
            run('systemctl','restart','lenav')
            ready(port)
            show_code()
        return
    if action=='port':
        new=port_for(int(input(tr('新端口','New port')+': ')))
        if input(tr('需同步修改反向代理，继续？','Update proxy afterwards. Continue?')+' [y/N] ').lower()!='y':
            return
        try:
            ENV.write_text(config.replace('127.0.0.1:'+str(port)+'\n','127.0.0.1:'+str(new)+'\n'))
            run('systemctl','restart','lenav')
            ready(new)
        except BaseException:
            ENV.write_text(config)
            run('systemctl','restart','lenav')
            raise
        print('http://127.0.0.1:'+str(new))
        return
    if action=='password':
        import getpass
        require(sys.stdin.isatty(),'TTY required')
        password=getpass.getpass(tr('新密码: ','New password: '))
        require(12<=len(password)<=72 and len(password.encode())<=72 and password==getpass.getpass(tr('再次输入: ','Repeat: ')),'Invalid password or mismatch')
        run('systemctl','stop','lenav')
        try:
            subprocess.run(['runuser','-u','lenav','-m','--',BIN,'set-password'],check=True,env={'PATH':os.environ['PATH'],'LENAV_ADMIN_PASSWORD':password,'LENAV_DATA_DIR':str(DATA)})
        finally:
            run('systemctl','start','lenav')
        return ready(port)
    if action=='status':
        print('http://127.0.0.1:'+str(port))
        return run('systemctl','--no-pager','status','lenav')
    if action=='restart':
        run('systemctl','restart','lenav')
        return ready(int(re.search(r'LENAV_ADDR=127.0.0.1:(\d+)',ENV.read_text())[1]))
    removing=action=='uninstall'
    if removing:
        print(paint(tr('将停用服务并移除命令、服务文件和程序。保留用户、配置及数据。','Remove service, command and binary. Keep account, configuration and data.'),91))
        if input(tr('输入 lenav 确认: ','Type lenav: '))!='lenav':
            return
    if input(paint(tr('将暂停服务并备份，继续？','Stop briefly for backup?')+' [y/N] ',93)).lower()!='y':
        return
    backup=APP/('backup-'+time.strftime('%Y%m%d-%H%M%S'))
    require(shutil.disk_usage(APP).free>int(subprocess.check_output(['du','-sb',DATA]).split()[0])+BIN.stat().st_size+(64<<20),'Insufficient free space')
    backup.mkdir(mode=0o700)
    shutil.copy2(BIN,backup/'lenav')
    shutil.copy2(ENV,backup/'lenav.env')
    active=subprocess.run(['systemctl','is-active','--quiet','lenav']).returncode==0
    run('systemctl','stop','lenav')
    try:
        run('cp','-a','--',DATA,backup/'data')
    except BaseException:
        if active:
            run('systemctl','start','lenav')
        raise
    print(paint(tr('备份完成','Backup saved'),92),backup)
    if removing:
        run('systemctl','disable','lenav')
        UNIT.unlink()
        run('systemctl','daemon-reload')
        BIN.unlink()
        CLI.unlink()
        print(tr('已保留','Kept'),DATA,CONF,APP)
    elif active:
        run('systemctl','start','lenav')

def main():
    global EN
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['install','update','status','restart','backup','uninstall','online','logs','code','renew','port','password'],nargs='?')
    parser.add_argument('--check',action='store_true')
    parser.add_argument('--port',type=int)
    parser.add_argument('--package')
    parser.add_argument('--channel',choices=['stable','preview'],default='preview')
    parser.add_argument('--version')
    parser.add_argument('--lang',choices=['zh','en'],default='zh')
    args=parser.parse_args()
    EN=args.lang=='en'
    print(paint('LeNav  /  Linux AMD64',94))
    check()
    print(paint(tr('系统依赖检查通过','System dependencies OK'),92))
    if not args.action and not args.check and CLI.is_file() and CLI.resolve()!=Path(__file__).resolve():
        print(tr('管理命令已存在，请确认属于 LeNav 后运行 sudo lenav','Command exists. Confirm it belongs to LeNav before running sudo lenav'))
        return
    if not args.action and not args.check:
        args.action='install' if args.package or args.port else menu(CLI.is_file())
        if args.action=='exit':
            return
        if args.action=='custom':
            args.port=int(input(tr('端口: ','Port: ')))
            args.action='install'
    expected=None
    if args.action=='online' or args.version or (not args.check and args.action=='install' and not args.package):
        require(not args.package and (args.check or args.action in ('install','update','online')),'Invalid package options')
        args.package,expected=online(args.channel,args.version)
        if args.action=='online':
            args.action='update'
    if args.check:
        if args.package:
            info,_=verify(fetch(args.package))
            require(not expected or version(expected)==version(info['version']),'Release mismatch')
            print(paint(tr('签名与校验通过','Signature and checksum verified'),92),info['version'],info['platform'])
        print(tr('可用端口示例','Available port example'),port_for(args.port))
        return
    require(os.geteuid()==0,tr('请使用 sudo','Run with sudo'))
    os.umask(0o077)
    if args.action in ('status','restart','backup','uninstall','logs','code','renew','port','password'):
        return manage(args.action)
    if args.action=='update':
        return update(args.package or (input(tr('升级包路径或 HTTPS 地址（回车使用后台上传的包）: ','Package path or HTTPS URL (blank for staged update): ')).strip() if sys.stdin.isatty() and 'update' not in sys.argv[1:] else None),expected)
    for p in (APP,DATA,CONF,UNIT,CLI,Path('/etc/lenav.env')):
        require(not os.path.lexists(p),tr('已有路径，停止安装 ','Path already exists: ')+str(p))
    for db in ('passwd','group'):
        require(subprocess.run(['getent',db,'lenav'],stdout=subprocess.DEVNULL).returncode==2,tr('已存在同名用户或组，或无法查询','Cannot reserve the lenav account or group'))
    require(not shutil.which('lenav') and unit_state()=='not-found',tr('已有命令或服务','Command or service already exists'))
    port=port_for(args.port)
    domain=input(tr('域名（留空仅本机初始化）: ','Domain (blank for local setup): ')).strip().lower()
    require(not domain or re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,250}\.[a-z]{2,63}',domain),tr('域名格式错误','Invalid domain'))
    info,binary=verify(fetch(args.package))
    require(not expected or version(expected)==version(info['version']),'Release mismatch')
    print(info['version'],tr('仅创建 lenav 用户、组和以下资源','Create the lenav user and group with these paths'),APP,DATA,CONF,UNIT,CLI,tr('端口','Port'),port)
    if input(paint(tr('确认安装？','Install?')+' [y/N] ',93)).lower()!='y':
        return
    require(available(port),tr('端口已被占用','Port in use'))
    require(CLI.parent.is_dir() and APP.parent.is_dir() and UNIT.parent.is_dir(),tr('缺少安装父目录','Missing parent directory'))
    require(shutil.disk_usage('/opt').free > len(binary)+33554432 and shutil.disk_usage('/var').free>67108864,tr('磁盘空间不足','Insufficient storage'))
    run('useradd','--system','--user-group','--no-create-home','--home-dir',DATA,'--shell','/usr/sbin/nologin','lenav')
    for path in (APP,DATA,CONF):
        path.mkdir(mode=0o700)
    APP.chmod(0o755)
    shutil.chown(DATA,'lenav','lenav')
    BIN.write_bytes(binary)
    BIN.chmod(0o755)
    ENV.write_text(f'LENAV_ADDR=127.0.0.1:{port}\nLENAV_DATA_DIR={DATA}\nLENAV_MANAGED=systemd\nLENAV_TRUSTED_PROXIES=127.0.0.1\nLENAV_SETUP_HOST={domain}\n')
    for target,content,mode in [(UNIT,SERVICE,0o644),(CLI,Path(__file__).read_text(),0o755)]:
        with target.open('x') as f:
            f.write(content)
        target.chmod(mode)
    run('systemctl','daemon-reload')
    run('systemctl','enable','--now','lenav')
    ready(port)
    print(tr('面板中创建域名站点，申请证书，添加反向代理。不要开放内部端口。','Create the site, enable TLS and configure a reverse proxy. Keep the internal port private.'))
    print(paint(tr('服务已启动，反向代理目标','Running. Reverse proxy target'),92),paint('http://127.0.0.1:'+str(port),96))
    print(tr('配置 HTTPS，保留 Host，覆盖 X-Real-IP 和 X-Forwarded-Proto。','Use HTTPS. Preserve Host and overwrite X-Real-IP and X-Forwarded-Proto.'))
    print(('https://'+domain if domain else 'http://127.0.0.1:'+str(port))+'/admin/setup')
    show_code()

if __name__=='__main__':
    try:
        main()
    except (EOFError,OSError,ValueError,KeyError,subprocess.SubprocessError,zipfile.BadZipFile) as err:
        sys.exit(paint(tr('停止：','Stopped: ')+str(err),91))
