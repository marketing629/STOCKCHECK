"""
WMS PRO — 殡葬专项版 v3.0
app.py  —  Flask 应用主文件
核心安全：价格脱敏中间件 + 严格权限隔离
"""

from flask import (Flask, request, jsonify, render_template,
                   Response, session, send_file, after_this_request)
from flask_cors import CORS
from functools import wraps
from datetime import datetime, timedelta
from io import BytesIO
import os, json, uuid, secrets, threading, queue, openpyxl
from models import (db, Category, Product, Package, package_product,
                    Transaction, AuditLog, User)

# ═══════════════════════════════════════════════════════════
#  APP SETUP
# ═══════════════════════════════════════════════════════════
app = Flask(__name__)
app.config.update(
    SECRET_KEY                   = os.environ.get('SECRET_KEY', secrets.token_hex(32)),
    SQLALCHEMY_DATABASE_URI      = os.environ.get('DATABASE_URL', 'sqlite:///wms_funeral.db'),
    SQLALCHEMY_TRACK_MODIFICATIONS = False,
    ADMIN_KEY                    = os.environ.get('ADMIN_KEY', 'EGQ123'),
    SESSION_COOKIE_SAMESITE      = 'Lax',
    PERMANENT_SESSION_LIFETIME   = timedelta(hours=12),
)
db.init_app(app)
CORS(app, supports_credentials=True)

# ═══════════════════════════════════════════════════════════
#  SSE HUB  (实时推送)
# ═══════════════════════════════════════════════════════════
_clients: list[queue.Queue] = []
_hub_lock = threading.Lock()

def broadcast(event: str, data: dict = {}):
    msg = f"event:{event}\ndata:{json.dumps(data, ensure_ascii=False)}\n\n"
    with _hub_lock:
        dead = []
        for q in _clients:
            try:   q.put_nowait(msg)
            except queue.Full: dead.append(q)
        for q in dead:
            try: _clients.remove(q)
            except ValueError: pass

# ═══════════════════════════════════════════════════════════
#  PRICE SANITIZATION MIDDLEWARE  ← 核心安全机制
#  挂载在 after_request：若响应包含 cost_price 而请求者非管理员
#  则物理剥离该字段，防止员工通过抓包获取价格信息
# ═══════════════════════════════════════════════════════════
@app.after_request
def sanitize_price(response):
    """
    双重防护：
    1. to_dict(admin=False) 不序列化价格字段（模型层）
    2. 此中间件兜底：若 JSON 响应中仍含 cost 字段，则剥离（传输层）
    """
    if session.get('is_admin'):
        return response                              # 管理员：原样放行
    if response.content_type and 'application/json' in response.content_type:
        try:
            raw  = response.get_data(as_text=True)
            data = json.loads(raw)
            data = _strip_price(data)
            response.set_data(json.dumps(data, ensure_ascii=False))
        except Exception:
            pass
    return response

_PRICE_KEYS = {'cost_price', 'cost_subtotal', 'unit_cost', 'price', 'cost'}

def _strip_price(obj):
    if isinstance(obj, dict):
        return {k: _strip_price(v) for k, v in obj.items() if k not in _PRICE_KEYS}
    if isinstance(obj, list):
        return [_strip_price(i) for i in obj]
    return obj

# ═══════════════════════════════════════════════════════════
#  AUDIT HELPER
# ═══════════════════════════════════════════════════════════
def audit(action: str, target: str = '', detail: str = ''):
    entry = AuditLog(
        user=session.get('username', '?'),
        is_admin=session.get('is_admin', False),
        action=action, target=target, detail=detail,
        ip=request.remote_addr or '',
    )
    db.session.add(entry)
    db.session.commit()

# ═══════════════════════════════════════════════════════════
#  AUTH DECORATORS
# ═══════════════════════════════════════════════════════════
def login_required(f):
    @wraps(f)
    def wrap(*a, **kw):
        if not session.get('username'):
            return jsonify({'error': 'Unauthorized'}), 401
        return f(*a, **kw)
    return wrap

def admin_required(f):
    @wraps(f)
    def wrap(*a, **kw):
        if not session.get('username'):
            return jsonify({'error': 'Unauthorized'}), 401
        if not session.get('is_admin'):
            return jsonify({'error': 'Admin required'}), 403
        return f(*a, **kw)
    return wrap

def is_admin() -> bool:
    return bool(session.get('is_admin'))

# ═══════════════════════════════════════════════════════════
#  PAGE
# ═══════════════════════════════════════════════════════════
@app.route('/', methods=['GET'])
def index():
    return render_template('index.html')

# ═══════════════════════════════════════════════════════════
#  AUTH
# ═══════════════════════════════════════════════════════════
@app.route('/api/login', methods=['POST'])
def api_login():
    d        = request.get_json(force=True) or {}
    username = (d.get('username') or '').strip()
    password = (d.get('password') or '').strip()
    role_req = d.get('role', 'staff')
    admin_key= (d.get('admin_key') or '').strip()

    if not username:
        return jsonify({'error': '请输入用户名'}), 400
    if role_req == 'admin' and admin_key != app.config['ADMIN_KEY']:
        return jsonify({'error': '管理员密钥错误'}), 401

    user = User.query.filter_by(username=username).first()
    if user:
        if user.pw_hash and not user.verify(password):
            return jsonify({'error': '密码错误'}), 401
        if not user.is_active:
            return jsonify({'error': '账号已停用'}), 403
        eff_role = 'admin' if role_req == 'admin' and admin_key == app.config['ADMIN_KEY'] else user.role
    else:
        eff_role = role_req if role_req == 'admin' else 'staff'
        user = User(username=username, pw_hash=User.hash(password) if password else '',
                    role=eff_role, created_by='self')
        db.session.add(user); db.session.commit()

    session.permanent = True
    session['username'] = username
    session['is_admin'] = (eff_role == 'admin')
    session['user_id']  = user.id
    audit('LOGIN', username, f'role={eff_role}')
    return jsonify({'ok': True, 'username': username, 'is_admin': eff_role == 'admin'})

@app.route('/api/logout', methods=['POST'])
def api_logout():
    audit('LOGOUT')
    session.clear()
    return jsonify({'ok': True})

@app.route('/api/me', methods=['GET'])
def api_me():
    if not session.get('username'):
        return jsonify({'logged_in': False})
    return jsonify({'logged_in': True, 'username': session['username'],
                    'is_admin': session.get('is_admin', False)})

# ═══════════════════════════════════════════════════════════
#  SSE
# ═══════════════════════════════════════════════════════════
@app.route('/api/sse', methods=['GET'])
@login_required
def api_sse():
    q = queue.Queue(maxsize=80)
    with _hub_lock: _clients.append(q)
    def gen():
        try:
            yield "event:connected\ndata:{}\n\n"
            while True:
                try:    yield q.get(timeout=28)
                except queue.Empty: yield ":ping\n\n"
        except GeneratorExit: pass
        finally:
            with _hub_lock:
                try: _clients.remove(q)
                except ValueError: pass
    return Response(gen(), mimetype='text/event-stream',
                    headers={'Cache-Control':'no-cache','X-Accel-Buffering':'no'})

# ═══════════════════════════════════════════════════════════
#  CATEGORIES
# ═══════════════════════════════════════════════════════════
@app.route('/api/categories', methods=['GET'])
@login_required
def cats_list():
    return jsonify([c.to_dict() for c in Category.query.order_by(Category.sort_order, Category.id).all()])

@app.route('/api/categories', methods=['POST'])
@admin_required
def cats_create():
    d = request.get_json(force=True) or {}
    n = (d.get('name') or '').strip()
    if not n: return jsonify({'error': 'Name required'}), 400
    if Category.query.filter_by(name=n).first(): return jsonify({'error': '已存在'}), 409
    c = Category(name=n, sort_order=(db.session.query(db.func.max(Category.sort_order)).scalar() or 0)+1)
    db.session.add(c); db.session.commit()
    audit('ADD_CAT', n)
    broadcast('cats_updated')
    return jsonify(c.to_dict()), 201

@app.route('/api/categories/<int:cid>', methods=['PUT'])
@admin_required
def cats_update(cid):
    c = Category.query.get_or_404(cid)
    d = request.get_json(force=True) or {}
    old = c.name
    if 'name' in d and d['name']: c.name = d['name'].strip()
    if 'sort_order' in d: c.sort_order = int(d['sort_order'])
    db.session.commit()
    audit('EDIT_CAT', f'{old}→{c.name}')
    broadcast('cats_updated')
    return jsonify(c.to_dict())

@app.route('/api/categories/<int:cid>', methods=['DELETE'])
@admin_required
def cats_delete(cid):
    c = Category.query.get_or_404(cid)
    Product.query.filter_by(category_id=cid).update({'category_id': None})
    name = c.name
    db.session.delete(c); db.session.commit()
    audit('DEL_CAT', name)
    broadcast('cats_updated')
    return jsonify({'ok': True})

@app.route('/api/categories/reorder', methods=['POST'])
@admin_required
def cats_reorder():
    for o in (request.get_json(force=True) or {}).get('order', []):
        Category.query.filter_by(id=o['id']).update({'sort_order': o['sort_order']})
    db.session.commit()
    broadcast('cats_updated')
    return jsonify({'ok': True})

# ═══════════════════════════════════════════════════════════
#  PRODUCTS
# ═══════════════════════════════════════════════════════════
@app.route('/api/products', methods=['GET'])
@login_required
def products_list():
    adm    = is_admin()
    status = request.args.get('status', 'approved')
    q_str  = request.args.get('q', '').lower()
    low    = request.args.get('low', '')   # low=1 → 仅低库存
    query  = Product.query.filter_by(is_deleted=False)
    if status == 'all' and adm: pass
    elif status == 'pending': query = query.filter_by(status='pending')
    else: query = query.filter_by(status='approved')
    if q_str:
        query = query.filter(db.or_(
            Product.sku.ilike(f'%{q_str}%'),
            Product.name.ilike(f'%{q_str}%'),
        ))
    if low == '1':
        query = query.filter(Product.stock <= Product.min_stock)
    products = query.order_by(Product.id).all()
    return jsonify([p.to_dict(admin=adm) for p in products])

@app.route('/api/products', methods=['POST'])
@login_required
def products_create():
    adm  = is_admin()
    d    = request.get_json(force=True) or {}
    sku  = (d.get('sku') or '').strip()
    name = (d.get('name') or '').strip()
    if not sku or not name: return jsonify({'error': 'SKU and name required'}), 400
    if Product.query.filter_by(sku=sku, is_deleted=False).first():
        return jsonify({'error': 'SKU already exists'}), 409
    iqty = max(0, int(d.get('initial_stock', 0) or 0))
    p = Product(
        sku=sku, name=name, unit=d.get('unit', '件'),
        category_id=d.get('category_id') or None,
        stock=iqty, min_stock=max(0, int(d.get('min_stock', 10) or 10)),
        cost_price=float(d.get('cost_price', 0) or 0) if adm else 0.0,
        status='approved' if adm else 'pending',
        created_by=session.get('username'),
    )
    db.session.add(p); db.session.flush()
    if iqty > 0:
        t = Transaction(product_id=p.id, sku=sku, product_name=name,
                        type='in', qty=iqty, stock_after=iqty,
                        cost_price=0, cost_subtotal=0,
                        usage='初始库存', operator=session.get('username', ''))
        db.session.add(t)
    db.session.commit()
    audit('ADD_PRODUCT', sku, name)
    broadcast('products_updated')
    return jsonify(p.to_dict(admin=adm)), 201

@app.route('/api/products/<int:pid>', methods=['GET'])
@login_required
def products_get(pid):
    p = Product.query.filter_by(id=pid, is_deleted=False).first_or_404()
    return jsonify(p.to_dict(admin=is_admin()))

@app.route('/api/products/<int:pid>', methods=['PUT'])
@admin_required
def products_update(pid):
    p = Product.query.filter_by(id=pid, is_deleted=False).first_or_404()
    d = request.get_json(force=True) or {}
    for f in ('name', 'unit'): 
        if f in d and d[f]: setattr(p, f, d[f].strip())
    if 'sku'         in d: p.sku         = d['sku'].strip()
    if 'category_id' in d: p.category_id = d['category_id'] or None
    if 'min_stock'   in d: p.min_stock   = max(0, int(d['min_stock'] or 0))
    if 'cost_price'  in d: p.cost_price  = float(d['cost_price'] or 0)
    db.session.commit()
    audit('EDIT_PRODUCT', p.sku, p.name)
    broadcast('products_updated')
    return jsonify(p.to_dict(admin=True))

@app.route('/api/products/<int:pid>', methods=['DELETE'])
@admin_required
def products_delete(pid):
    p = Product.query.filter_by(id=pid, is_deleted=False).first_or_404()
    p.is_deleted = True                  # Soft Delete
    db.session.commit()
    audit('DEL_PRODUCT', p.sku, p.name)
    broadcast('products_updated')
    return jsonify({'ok': True})

@app.route('/api/products/<int:pid>/approve', methods=['POST'])
@admin_required
def products_approve(pid):
    p = Product.query.filter_by(id=pid, is_deleted=False).first_or_404()
    p.status = 'approved'
    db.session.commit()
    audit('APPROVE_PRODUCT', p.sku, p.name)
    broadcast('products_updated')
    return jsonify(p.to_dict(admin=True))

@app.route('/api/products/sku/<path:sku>', methods=['GET'])
@login_required
def products_by_sku(sku):
    p = Product.query.filter_by(sku=sku, status='approved', is_deleted=False).first()
    if not p: return jsonify({'error': 'Not found'}), 404
    return jsonify(p.to_dict(admin=is_admin()))

# ═══════════════════════════════════════════════════════════
#  PACKAGES  (套餐)
# ═══════════════════════════════════════════════════════════
@app.route('/api/packages', methods=['GET'])
@login_required
def packages_list():
    adm  = is_admin()
    pkgs = Package.query.filter_by(is_active=True).order_by(Package.sort_order, Package.id).all()
    return jsonify([p.to_dict(admin=adm) for p in pkgs])

@app.route('/api/packages', methods=['POST'])
@admin_required
def packages_create():
    d    = request.get_json(force=True) or {}
    name = (d.get('name') or '').strip()
    if not name: return jsonify({'error': 'Name required'}), 400
    if Package.query.filter_by(name=name).first(): return jsonify({'error': '套餐名已存在'}), 409
    pkg = Package(name=name, description=d.get('description',''),
                  created_by=session.get('username',''))
    db.session.add(pkg); db.session.flush()
    # 添加物品
    for item in (d.get('items') or []):
        p = Product.query.filter_by(id=item['product_id'], is_deleted=False).first()
        if not p: continue
        pkg.products.append(p)
        db.session.execute(
            package_product.update()
            .where(package_product.c.package_id == pkg.id)
            .where(package_product.c.product_id == p.id)
            .values(default_qty=max(1, int(item.get('default_qty', 1))))
        )
    db.session.commit()
    audit('ADD_PACKAGE', pkg.name)
    broadcast('packages_updated')
    return jsonify(pkg.to_dict(admin=True)), 201

@app.route('/api/packages/<int:pkid>', methods=['GET'])
@login_required
def packages_get(pkid):
    pkg = Package.query.get_or_404(pkid)
    return jsonify(pkg.to_dict(admin=is_admin()))

@app.route('/api/packages/<int:pkid>', methods=['PUT'])
@admin_required
def packages_update(pkid):
    pkg = Package.query.get_or_404(pkid)
    d   = request.get_json(force=True) or {}
    if 'name'        in d: pkg.name        = d['name'].strip()
    if 'description' in d: pkg.description = d['description']
    if 'is_active'   in d: pkg.is_active   = bool(d['is_active'])
    if 'sort_order'  in d: pkg.sort_order  = int(d['sort_order'])

    # 更新物品列表
    if 'items' in d:
        # 清除旧关联
        db.session.execute(package_product.delete().where(package_product.c.package_id == pkid))
        pkg.products.clear()
        db.session.flush()
        for item in (d.get('items') or []):
            p = Product.query.filter_by(id=item['product_id'], is_deleted=False).first()
            if not p: continue
            pkg.products.append(p)
            db.session.execute(
                package_product.update()
                .where(package_product.c.package_id == pkid)
                .where(package_product.c.product_id == p.id)
                .values(default_qty=max(1, int(item.get('default_qty', 1))))
            )
    db.session.commit()
    audit('EDIT_PACKAGE', pkg.name)
    broadcast('packages_updated')
    return jsonify(pkg.to_dict(admin=True))

@app.route('/api/packages/<int:pkid>', methods=['DELETE'])
@admin_required
def packages_delete(pkid):
    pkg = Package.query.get_or_404(pkid)
    name = pkg.name
    pkg.is_active = False
    db.session.commit()
    audit('DEL_PACKAGE', name)
    broadcast('packages_updated')
    return jsonify({'ok': True})

# ═══════════════════════════════════════════════════════════
#  TRANSACTIONS  出入库
# ═══════════════════════════════════════════════════════════
@app.route('/api/transactions', methods=['GET'])
@login_required
def txn_list():
    adm   = is_admin()
    start = request.args.get('start', '')
    end   = request.args.get('end', '')
    ttype = request.args.get('type', '')
    q_str = request.args.get('q', '').lower()
    limit = int(request.args.get('limit', 300))

    query = Transaction.query.filter_by(is_deleted=False)
    if ttype:  query = query.filter_by(type=ttype)
    if start:  query = query.filter(Transaction.timestamp >= start)
    if end:    query = query.filter(Transaction.timestamp <= end + ' 23:59:59')
    if q_str:
        query = query.filter(db.or_(
            Transaction.product_name.ilike(f'%{q_str}%'),
            Transaction.sku.ilike(f'%{q_str}%'),
            Transaction.deceased_name.ilike(f'%{q_str}%'),
            Transaction.usage.ilike(f'%{q_str}%'),
        ))
    txns = query.order_by(Transaction.timestamp.desc()).limit(limit).all()
    return jsonify([t.to_dict(admin=adm) for t in txns])

@app.route('/api/transactions', methods=['POST'])
@login_required
def txn_create():
    """
    单品出入库
    """
    adm       = is_admin()
    d         = request.get_json(force=True) or {}
    sku       = (d.get('sku') or '').strip()
    qty       = int(d.get('qty', 0) or 0)
    ttype     = d.get('type', 'in')
    usage     = (d.get('usage') or '').strip()
    deceased  = (d.get('deceased_name') or '').strip()
    operator  = (d.get('operator') or session.get('username', '')).strip()

    if not sku or qty <= 0 or not usage:
        return jsonify({'error': 'sku/qty/usage required'}), 400

    p = Product.query.filter_by(sku=sku, status='approved', is_deleted=False).first()
    if not p: return jsonify({'error': '物品不存在或未审核'}), 404
    if ttype == 'out' and qty > p.stock:
        return jsonify({'error': f'库存不足（当前 {p.stock}）'}), 400

    p.stock += qty if ttype == 'in' else -qty
    cost      = p.cost_price if adm else 0.0
    subtotal  = cost * qty if ttype == 'out' else 0.0
    t = Transaction(product_id=p.id, sku=sku, product_name=p.name,
                    type=ttype, qty=qty, stock_after=p.stock,
                    cost_price=cost, cost_subtotal=subtotal,
                    deceased_name=deceased, usage=usage,
                    remark=d.get('remark',''), operator=operator)
    db.session.add(t); db.session.commit()
    audit(ttype.upper(), sku, f'×{qty} → {usage}')
    broadcast('products_updated')
    return jsonify(t.to_dict(admin=adm)), 201

@app.route('/api/transactions/batch', methods=['POST'])
@login_required
def txn_batch():
    """
    套餐批量出库
    body: {
        package_name: str,
        deceased_name: str,
        usage: str,
        operator: str,
        remark: str,
        items: [{sku, qty}]   ← 员工可修改数量
    }
    """
    adm      = is_admin()
    d        = request.get_json(force=True) or {}
    items    = d.get('items') or []
    usage    = (d.get('usage') or '').strip()
    deceased = (d.get('deceased_name') or '').strip()
    operator = (d.get('operator') or session.get('username', '')).strip()
    pkg_name = (d.get('package_name') or '').strip()

    if not items or not usage:
        return jsonify({'error': 'items and usage required'}), 400

    batch_id = str(uuid.uuid4())
    results  = []
    errors   = []

    for item in items:
        sku = (item.get('sku') or '').strip()
        qty = int(item.get('qty', 0) or 0)
        if not sku or qty <= 0: continue

        p = Product.query.filter_by(sku=sku, status='approved', is_deleted=False).first()
        if not p: errors.append(f'{sku} 不存在'); continue
        if qty > p.stock: errors.append(f'{p.name} 库存不足（当前 {p.stock}，需 {qty}）'); continue

        p.stock -= qty
        cost     = p.cost_price if adm else 0.0
        t = Transaction(
            batch_id=batch_id, product_id=p.id, sku=sku, product_name=p.name,
            type='out', qty=qty, stock_after=p.stock,
            cost_price=cost, cost_subtotal=cost * qty,
            deceased_name=deceased, usage=usage, package_name=pkg_name,
            remark=d.get('remark', ''), operator=operator,
        )
        db.session.add(t)
        results.append(t)

    if errors:
        db.session.rollback()
        return jsonify({'error': '套餐出库失败', 'details': errors}), 400

    db.session.commit()
    audit('BATCH_OUT', pkg_name, f'batch={batch_id} ×{len(results)} lines')
    broadcast('products_updated')
    return jsonify({'ok': True, 'batch_id': batch_id,
                    'count': len(results),
                    'transactions': [t.to_dict(admin=adm) for t in results]}), 201

@app.route('/api/transactions/<int:tid>', methods=['PUT'])
@admin_required
def txn_update(tid):
    t = Transaction.query.filter_by(id=tid, is_deleted=False).first_or_404()
    d = request.get_json(force=True) or {}
    if 'usage'         in d: t.usage         = d['usage']
    if 'remark'        in d: t.remark        = d['remark']
    if 'deceased_name' in d: t.deceased_name = d['deceased_name']
    db.session.commit()
    audit('EDIT_TXN', str(tid))
    return jsonify(t.to_dict(admin=True))

@app.route('/api/transactions/<int:tid>', methods=['DELETE'])
@admin_required
def txn_soft_delete(tid):
    """Soft Delete：设置 is_deleted=True 并记录审计"""
    t = Transaction.query.filter_by(id=tid, is_deleted=False).first_or_404()
    t.is_deleted = True
    t.deleted_by = session.get('username', '')
    t.deleted_at = datetime.utcnow()
    db.session.commit()
    audit('SOFT_DEL_TXN', str(tid), f'{t.product_name} ×{t.qty}')
    return jsonify({'ok': True})

# ═══════════════════════════════════════════════════════════
#  REPORT
# ═══════════════════════════════════════════════════════════
@app.route('/api/report', methods=['GET'])
@admin_required
def api_report():
    period = request.args.get('period', 'custom')
    start  = request.args.get('start', '')
    end    = request.args.get('end', '')
    now    = datetime.utcnow()
    if period == 'today': start = end = now.strftime('%Y-%m-%d')
    elif period == 'month': start = now.replace(day=1).strftime('%Y-%m-%d'); end = now.strftime('%Y-%m-%d')
    elif period == 'half':  start = (now - timedelta(days=183)).strftime('%Y-%m-%d'); end = now.strftime('%Y-%m-%d')
    elif period == 'year':  start = now.replace(month=1,day=1).strftime('%Y-%m-%d'); end = now.strftime('%Y-%m-%d')

    q = Transaction.query.filter_by(type='out', is_deleted=False)
    if start: q = q.filter(Transaction.timestamp >= start)
    if end:   q = q.filter(Transaction.timestamp <= end + ' 23:59:59')
    txns = q.order_by(Transaction.timestamp).all()

    groups: dict = {}
    for t in txns:
        k = t.deceased_name or t.usage or '未分类'
        if k not in groups:
            groups[k] = {'txns': [], 'total_cost': 0.0, 'total_qty': 0}
        groups[k]['txns'].append(t.to_dict(admin=True))
        groups[k]['total_cost'] += t.cost_subtotal or 0
        groups[k]['total_qty']  += t.qty

    return jsonify({'groups': groups,
                    'grand_total': sum(g['total_cost'] for g in groups.values()),
                    'start': start, 'end': end})

# ═══════════════════════════════════════════════════════════
#  EXCEL EXPORT
# ═══════════════════════════════════════════════════════════
@app.route('/api/export/excel', methods=['GET'])
@admin_required
def api_export():
    start = request.args.get('start', '')
    end   = request.args.get('end', '')
    q     = Transaction.query.filter_by(is_deleted=False)
    if start: q = q.filter(Transaction.timestamp >= start)
    if end:   q = q.filter(Transaction.timestamp <= end + ' 23:59:59')
    txns  = q.order_by(Transaction.timestamp.desc()).all()
    prods = Product.query.filter_by(is_deleted=False).all()
    pkgs  = Package.query.all()
    logs  = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(500).all()

    wb = openpyxl.Workbook()

    # ── Sheet 1: 出入库记录 ──
    ws1 = wb.active; ws1.title = '出入库记录'
    ws1.append(['时间', '场次/逝者', '物品名称', 'SKU', '类型', '数量',
                '入库原价(RM)', '成本小计(RM)', '套餐', '用途', '备注', '操作人', '操作后库存'])
    for t in txns:
        ws1.append([t.timestamp.strftime('%Y-%m-%d %H:%M'),
                    t.deceased_name, t.product_name, t.sku,
                    'IN' if t.type=='in' else 'OUT', t.qty,
                    t.cost_price or 0, t.cost_subtotal or 0,
                    t.package_name or '', t.usage, t.remark,
                    t.operator, t.stock_after])

    # ── Sheet 2: 库存总览 ──
    ws2 = wb.create_sheet('库存总览')
    ws2.append(['SKU','名称','单位','分类','原价(RM)','库存','最低库存','库存价值(RM)','状态'])
    for p in prods:
        ws2.append([p.sku, p.name, p.unit,
                    p.category.name if p.category else '',
                    p.cost_price, p.stock, p.min_stock,
                    p.cost_price * p.stock, p.status])

    # ── Sheet 3: 套餐定义 ──
    ws3 = wb.create_sheet('套餐配置')
    ws3.append(['套餐名称','说明','物品SKU','物品名称','默认数量','状态'])
    for pkg in pkgs:
        for item in pkg.items_with_qty(admin=True):
            ws3.append([pkg.name, pkg.description, item['sku'], item['name'],
                        item['default_qty'], '启用' if pkg.is_active else '停用'])

    # ── Sheet 4: 审计日志 ──
    ws4 = wb.create_sheet('操作日志')
    ws4.append(['时间','用户','管理员','操作','对象','详情','IP'])
    for lg in logs:
        ws4.append([lg.timestamp.strftime('%Y-%m-%d %H:%M:%S'), lg.user,
                    '是' if lg.is_admin else '否', lg.action, lg.target, lg.detail, lg.ip])

    buf = BytesIO()
    wb.save(buf); buf.seek(0)
    fname = f'WMS殡葬_{start or "ALL"}_{end or "ALL"}.xlsx'
    return send_file(buf, as_attachment=True, download_name=fname,
                     mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')

# ═══════════════════════════════════════════════════════════
#  USERS
# ═══════════════════════════════════════════════════════════
@app.route('/api/users', methods=['GET'])
@admin_required
def users_list():
    return jsonify([u.to_dict() for u in User.query.order_by(User.id).all()])

@app.route('/api/users', methods=['POST'])
@admin_required
def users_create():
    d = request.get_json(force=True) or {}
    u_name = (d.get('username') or '').strip()
    if not u_name: return jsonify({'error': 'Username required'}), 400
    if User.query.filter_by(username=u_name).first(): return jsonify({'error': '用户名已存在'}), 409
    pw = (d.get('password') or '').strip()
    u  = User(username=u_name, pw_hash=User.hash(pw) if pw else '',
              role=d.get('role','staff'), note=d.get('note',''),
              created_by=session.get('username','admin'))
    db.session.add(u); db.session.commit()
    audit('CREATE_USER', u_name)
    return jsonify(u.to_dict()), 201

@app.route('/api/users/<int:uid>', methods=['PUT'])
@admin_required
def users_update(uid):
    u = User.query.get_or_404(uid)
    d = request.get_json(force=True) or {}
    if 'role'      in d: u.role      = d['role']
    if 'is_active' in d: u.is_active = bool(d['is_active'])
    if 'note'      in d: u.note      = d['note']
    if 'password'  in d and d['password']: u.pw_hash = User.hash(d['password'])
    db.session.commit()
    audit('UPDATE_USER', u.username)
    return jsonify(u.to_dict())

@app.route('/api/users/<int:uid>', methods=['DELETE'])
@admin_required
def users_delete(uid):
    u = User.query.get_or_404(uid)
    if u.username == session.get('username'):
        return jsonify({'error': '不能删除自己'}), 400
    name = u.username
    db.session.delete(u); db.session.commit()
    audit('DELETE_USER', name)
    return jsonify({'ok': True})

# ═══════════════════════════════════════════════════════════
#  AUDIT LOGS
# ═══════════════════════════════════════════════════════════
@app.route('/api/logs', methods=['GET'])
@admin_required
def api_logs():
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(200).all()
    return jsonify([lg.to_dict() for lg in logs])

# ═══════════════════════════════════════════════════════════
#  DB INIT + SEED
# ═══════════════════════════════════════════════════════════
DEFAULT_CATS = ['寿衣寿具','灵堂布置','纸扎祭品','香烛纸钱','花圈花牌','仪式用品','其他杂项']
DEFAULT_PRODUCTS = [
    ('SKU-001','寿衣套装','套','寿衣寿具',1, 5, 280.0),
    ('SKU-002','白色蜡烛','支','香烛纸钱',100,20, 1.5),
    ('SKU-003','线香（盒）','盒','香烛纸钱',50, 10, 8.0),
    ('SKU-004','金银纸（扎）','扎','香烛纸钱',200,30, 5.0),
    ('SKU-005','白菊花圈','个','花圈花牌',10, 3, 45.0),
    ('SKU-006','白布（米）','米','灵堂布置',100,20, 3.5),
    ('SKU-007','黑纱（米）','米','灵堂布置',50, 10, 4.0),
    ('SKU-008','寿桃（对）','对','纸扎祭品',20, 5, 12.0),
    ('SKU-009','招魂幡','支','仪式用品',20, 5, 15.0),
    ('SKU-010','骨灰盒（标准）','个','其他杂项',5,  2, 320.0),
]
DEFAULT_PKGS = [
    ('五七配套', '五七祭祀标准配套', [
        ('SKU-002',5),('SKU-003',2),('SKU-004',3),('SKU-005',2),('SKU-009',1),
    ]),
    ('标准火化套餐','火化仪式基础物资',[
        ('SKU-001',1),('SKU-002',10),('SKU-003',3),('SKU-004',5),
        ('SKU-005',2),('SKU-006',5),('SKU-010',1),
    ]),
    ('灵堂布置套餐','灵堂搭建所需物资',[
        ('SKU-006',20),('SKU-007',10),('SKU-005',4),('SKU-002',20),('SKU-008',2),
    ]),
]

def init_db():
    with app.app_context():
        db.create_all()
        # Seed categories
        cat_map = {}
        if not Category.query.first():
            for i, name in enumerate(DEFAULT_CATS):
                c = Category(name=name, sort_order=i)
                db.session.add(c)
            db.session.commit()
        for c in Category.query.all():
            cat_map[c.name] = c.id
        # Seed products
        if not Product.query.first():
            for sku, name, unit, cat, stock, min_s, cost in DEFAULT_PRODUCTS:
                p = Product(sku=sku, name=name, unit=unit,
                            category_id=cat_map.get(cat),
                            stock=stock, min_stock=min_s,
                            cost_price=cost, status='approved', created_by='system')
                db.session.add(p)
            db.session.commit()
        # Seed packages
        if not Package.query.first():
            prod_map = {p.sku: p for p in Product.query.all()}
            for pname, pdesc, pitems in DEFAULT_PKGS:
                pkg = Package(name=pname, description=pdesc, created_by='system')
                db.session.add(pkg); db.session.flush()
                for sku, qty in pitems:
                    p = prod_map.get(sku)
                    if not p: continue
                    pkg.products.append(p)
                    db.session.execute(
                        package_product.update()
                        .where(package_product.c.package_id == pkg.id)
                        .where(package_product.c.product_id == p.id)
                        .values(default_qty=qty)
                    )
            db.session.commit()
        # Default admin
        if not User.query.filter_by(username='admin').first():
            db.session.add(User(username='admin', pw_hash=User.hash('admin888'),
                                role='admin', note='系统默认管理员'))
            db.session.commit()

if __name__ == '__main__':
    init_db()
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port,
            debug=os.environ.get('DEBUG','0')=='1')
