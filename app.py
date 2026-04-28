from flask import Flask, request, jsonify
from flask_cors import CORS
import ssl, socket, hashlib, os
from datetime import datetime

app = Flask(__name__, static_folder='.', static_url_path='')
CORS(app)

ADMIN_KEY      = os.environ.get('ADMIN_KEY',      'cyberintel_admin_2025')
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD',  'Admin@1234')
DATABASE_URL   = os.environ.get('DATABASE_URL',    '')
USE_PG         = bool(DATABASE_URL)

if USE_PG:
    import psycopg2, psycopg2.extras
    print('DB: PostgreSQL (Railway)')
else:
    import sqlite3
    DB_PATH = os.path.join(os.path.dirname(__file__), 'users.db')
    print('DB: SQLite (local)')

def get_db():
    if USE_PG:
        url = DATABASE_URL.replace('postgres://', 'postgresql://', 1)
        return psycopg2.connect(url, cursor_factory=psycopg2.extras.RealDictCursor)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def _p():
    return '%s' if USE_PG else '?'

def fetchone(conn, sql, params=()):
    cur = conn.cursor()
    cur.execute(sql, params)
    row = cur.fetchone()
    return dict(row) if row else None

def fetchall(conn, sql, params=()):
    cur = conn.cursor()
    cur.execute(sql, params)
    return [dict(r) for r in cur.fetchall()]

def execute(conn, sql, params=()):
    cur = conn.cursor()
    cur.execute(sql, params)
    conn.commit()

def _hash(plain):
    return hashlib.sha256(('ci_salt_2025_' + plain).encode()).hexdigest()

def init_db():
    conn = get_db()
    try:
        p = _p()
        if USE_PG:
            execute(conn, '''CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY, name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE, password TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                created_at TEXT NOT NULL, last_login TEXT)''')
            execute(conn, '''CREATE TABLE IF NOT EXISTS scan_history (
                id SERIAL PRIMARY KEY,
                user_email TEXT NOT NULL,
                tool TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                input TEXT NOT NULL,
                summary TEXT NOT NULL,
                result_json TEXT NOT NULL,
                timestamp TEXT NOT NULL)''')
            row = fetchone(conn, 'SELECT COUNT(*) as count FROM users')
            count = row['count']
        else:
            execute(conn, '''CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE, password TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                created_at TEXT NOT NULL, last_login TEXT)''')
            execute(conn, '''CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_email TEXT NOT NULL,
                tool TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                input TEXT NOT NULL,
                summary TEXT NOT NULL,
                result_json TEXT NOT NULL,
                timestamp TEXT NOT NULL)''')
            row = fetchone(conn, 'SELECT COUNT(*) as count FROM users')
            count = row['count']

        if count == 0:
            now = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
            execute(conn,
                f'INSERT INTO users (name,email,password,role,created_at) VALUES ({p},{p},{p},{p},{p})',
                ('Admin User', 'admin@secscanner.io', _hash(ADMIN_PASSWORD), 'admin', now))
            print('Admin account created: admin@secscanner.io')
    finally:
        conn.close()

# ── Safe init: if two workers race on first deploy, ignore the duplicate error ──
try:
    init_db()
except Exception as _init_err:
    print(f'[init_db] Warning (safe to ignore on redeploy): {_init_err}')

@app.route('/')
def index():
    return app.send_static_file('index.html')

@app.route('/health')
def health():
    return jsonify({'status': 'ok', 'db': 'postgresql' if USE_PG else 'sqlite'}), 200

@app.route('/api/auth/register', methods=['POST'])
def register():
    data  = request.get_json(silent=True) or {}
    name  = (data.get('name') or '').strip()
    email = (data.get('email') or '').strip().lower()
    pwd   = data.get('password', '')
    if not name or not email or not pwd:
        return jsonify({'status':'error','message':'All fields required'}), 400
    conn = get_db()
    try:
        p = _p()
        if fetchone(conn, f'SELECT id FROM users WHERE email={p}', (email,)):
            return jsonify({'status':'error','message':'Email already registered'}), 409
        now = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
        execute(conn,
            f'INSERT INTO users (name,email,password,role,created_at) VALUES ({p},{p},{p},{p},{p})',
            (name, email, _hash(pwd), 'user', now))
        return jsonify({'status':'success','message':'Account created'}), 201
    except Exception as e:
        return jsonify({'status':'error','message':str(e)}), 500
    finally:
        conn.close()

@app.route('/api/auth/login', methods=['POST'])
def login():
    data  = request.get_json(silent=True) or {}
    email = (data.get('email') or '').strip().lower()
    pwd   = data.get('password', '')
    if not email or not pwd:
        return jsonify({'status':'error','message':'Email and password required'}), 400
    conn = get_db()
    try:
        p    = _p()
        user = fetchone(conn, f'SELECT * FROM users WHERE email={p}', (email,))
        if not user or user['password'] != _hash(pwd):
            return jsonify({'status':'error','message':'Invalid email or password'}), 401
        now = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
        execute(conn, f'UPDATE users SET last_login={p} WHERE id={p}', (now, user['id']))
        return jsonify({'status':'success','user':{
            'name':user['name'],'email':user['email'],'role':user['role']}})
    except Exception as e:
        return jsonify({'status':'error','message':str(e)}), 500
    finally:
        conn.close()

@app.route('/api/admin/users', methods=['GET'])
def admin_users():
    if request.args.get('admin_key','') != ADMIN_KEY:
        return jsonify({'status':'error','message':'Unauthorized'}), 403
    conn = get_db()
    try:
        rows = fetchall(conn,'SELECT id,name,email,role,created_at,last_login FROM users ORDER BY created_at DESC')
        return jsonify({'status':'success','count':len(rows),'users':[
            {**r,'last_login':r['last_login'] or 'Never'} for r in rows]})
    finally:
        conn.close()

@app.route('/api/admin/users/<int:uid>', methods=['DELETE'])
def admin_delete(uid):
    if request.args.get('admin_key','') != ADMIN_KEY:
        return jsonify({'status':'error','message':'Unauthorized'}), 403
    conn = get_db()
    try:
        p = _p()
        if not fetchone(conn, f'SELECT id FROM users WHERE id={p}', (uid,)):
            return jsonify({'status':'error','message':'Not found'}), 404
        execute(conn, f'DELETE FROM users WHERE id={p}', (uid,))
        return jsonify({'status':'success'})
    finally:
        conn.close()

@app.route('/api/admin/users/<int:uid>/role', methods=['PATCH'])
def admin_role(uid):
    if request.args.get('admin_key','') != ADMIN_KEY:
        return jsonify({'status':'error','message':'Unauthorized'}), 403
    data = request.get_json(silent=True) or {}
    role = data.get('role','')
    if role not in ('admin','user'):
        return jsonify({'status':'error','message':'Invalid role'}), 400
    conn = get_db()
    try:
        p = _p()
        execute(conn, f'UPDATE users SET role={p} WHERE id={p}', (role, uid))
        return jsonify({'status':'success','role':role})
    finally:
        conn.close()

@app.route('/api/admin/key', methods=['POST'])
def admin_key_ep():
    data  = request.get_json(silent=True) or {}
    email = (data.get('email') or '').strip().lower()
    pwd   = data.get('password','')
    conn  = get_db()
    try:
        p    = _p()
        user = fetchone(conn, f'SELECT * FROM users WHERE email={p}', (email,))
        if not user or user['password'] != _hash(pwd) or user['role'] != 'admin':
            return jsonify({'status':'error'}), 403
        return jsonify({'status':'success','key':ADMIN_KEY})
    finally:
        conn.close()

import json as _json

@app.route('/api/history', methods=['GET'])
def get_history():
    email = request.args.get('email', '').strip().lower()
    if not email:
        return jsonify({'status': 'error', 'message': 'Email required'}), 400
    conn = get_db()
    try:
        p = _p()
        rows = fetchall(conn,
            f'SELECT * FROM scan_history WHERE user_email={p} ORDER BY id DESC LIMIT 200',
            (email,))
        for r in rows:
            try:
                r['result'] = _json.loads(r['result_json'])
            except Exception:
                r['result'] = {'summary': r.get('summary', ''), 'rows': []}
        return jsonify({'status': 'success', 'history': rows})
    finally:
        conn.close()

@app.route('/api/history', methods=['POST'])
def save_history():
    data = request.get_json(silent=True) or {}
    email = (data.get('email') or '').strip().lower()
    tool = data.get('tool', '')
    tool_name = data.get('toolName', '')
    inp = data.get('input', '')
    summary = data.get('summary', '')
    result_json = _json.dumps(data.get('result', {}))
    timestamp = data.get('timestamp', datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%S'))
    if not email or not tool or not inp:
        return jsonify({'status': 'error', 'message': 'Missing fields'}), 400
    conn = get_db()
    try:
        p = _p()
        if USE_PG:
            cur = conn.cursor()
            cur.execute(
                f'INSERT INTO scan_history (user_email,tool,tool_name,input,summary,result_json,timestamp) VALUES ({p},{p},{p},{p},{p},{p},{p}) RETURNING id',
                (email, tool, tool_name, inp, summary, result_json, timestamp))
            new_id = cur.fetchone()['id']
            conn.commit()
        else:
            cur = conn.cursor()
            cur.execute(
                f'INSERT INTO scan_history (user_email,tool,tool_name,input,summary,result_json,timestamp) VALUES ({p},{p},{p},{p},{p},{p},{p})',
                (email, tool, tool_name, inp, summary, result_json, timestamp))
            new_id = cur.lastrowid
            conn.commit()
        return jsonify({'status': 'success', 'id': new_id}), 201
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500
    finally:
        conn.close()

@app.route('/api/history/<int:hid>', methods=['DELETE'])
def delete_history(hid):
    email = request.args.get('email', '').strip().lower()
    if not email:
        return jsonify({'status': 'error', 'message': 'Email required'}), 400
    conn = get_db()
    try:
        p = _p()
        row = fetchone(conn, f'SELECT id FROM scan_history WHERE id={p} AND user_email={p}', (hid, email))
        if not row:
            return jsonify({'status': 'error', 'message': 'Not found'}), 404
        execute(conn, f'DELETE FROM scan_history WHERE id={p}', (hid,))
        return jsonify({'status': 'success'})
    finally:
        conn.close()

@app.route('/api/history/clear', methods=['DELETE'])
def clear_history():
    email = request.args.get('email', '').strip().lower()
    if not email:
        return jsonify({'status': 'error', 'message': 'Email required'}), 400
    conn = get_db()
    try:
        p = _p()
        execute(conn, f'DELETE FROM scan_history WHERE user_email={p}', (email,))
        return jsonify({'status': 'success'})
    finally:
        conn.close()

@app.route('/api/ssl')
def ssl_check():
    domain = request.args.get('domain','').strip()
    if not domain:
        return jsonify({'status':'error','message':'No domain provided'}), 400
    domain = domain.replace('https://','').replace('http://','').split('/')[0]
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain,443),timeout=8) as sock:
            with ctx.wrap_socket(sock,server_hostname=domain) as s:
                cert      = s.getpeercert()
                issuer    = dict(x[0] for x in cert.get('issuer',[]))
                subject   = dict(x[0] for x in cert.get('subject',[]))
                expiry    = datetime.strptime(cert.get('notAfter',''),'%b %d %H:%M:%S %Y %Z')
                start     = datetime.strptime(cert.get('notBefore',''),'%b %d %H:%M:%S %Y %Z')
                days_left = (expiry - datetime.utcnow()).days
                sans      = [v for (t,v) in cert.get('subjectAltName',[]) if t=='DNS']
                ci        = s.cipher()
                return jsonify({'status':'success','domain':domain,
                    'common_name':subject.get('commonName',domain),
                    'issuer':issuer.get('organizationName','N/A'),
                    'valid_from':start.strftime('%Y-%m-%d'),
                    'valid_to':expiry.strftime('%Y-%m-%d'),
                    'days_remaining':days_left,'expired':days_left<0,
                    'expiring_soon':0<days_left<30,'sans':sans[:6],
                    'tls_version':s.version() or 'TLS',
                    'cipher':ci[0] if ci else 'N/A'})
    except socket.timeout:
        return jsonify({'status':'error','message':'Connection timed out'})
    except socket.gaierror:
        return jsonify({'status':'error','message':'Invalid domain'})
    except ssl.SSLError as e:
        return jsonify({'status':'error','message':f'SSL error: {e}'})
    except Exception as e:
        return jsonify({'status':'error','message':str(e)})

if __name__ == '__main__':
    port = int(os.environ.get('PORT',5000))
    app.run(host='0.0.0.0', port=port, debug=False)