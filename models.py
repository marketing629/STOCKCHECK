"""
WMS PRO — 殡葬专项版 v3.0
models.py  —  数据库模型定义
"""
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()

# ── 多对多关联表：套餐 ↔ 物品（含默认数量）──────────────────
package_product = db.Table(
    'package_product',
    db.Column('package_id', db.Integer, db.ForeignKey('packages.id',  ondelete='CASCADE'), primary_key=True),
    db.Column('product_id',  db.Integer, db.ForeignKey('products.id', ondelete='CASCADE'), primary_key=True),
    db.Column('default_qty', db.Integer, default=1, nullable=False),
)


class Category(db.Model):
    __tablename__ = 'categories'
    id         = db.Column(db.Integer, primary_key=True)
    name       = db.Column(db.String(80),  nullable=False, unique=True)
    sort_order = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    products   = db.relationship('Product', backref='category', lazy='dynamic')

    def to_dict(self):
        return {'id': self.id, 'name': self.name, 'sort_order': self.sort_order}


class Product(db.Model):
    """
    物品主表
    ⚠️  cost_price 严禁在非管理员响应中出现（后端物理隔离）
    """
    __tablename__ = 'products'
    id          = db.Column(db.Integer, primary_key=True)
    sku         = db.Column(db.String(64),  nullable=False, unique=True, index=True)
    name        = db.Column(db.String(200), nullable=False)
    unit        = db.Column(db.String(30),  default='件')
    category_id = db.Column(db.Integer, db.ForeignKey('categories.id'), nullable=True)
    stock       = db.Column(db.Integer, default=0,  nullable=False)
    min_stock   = db.Column(db.Integer, default=10, nullable=False)   # 低库存阈值
    cost_price  = db.Column(db.Float,   default=0.0, nullable=False)  # 仅管理员
    status      = db.Column(db.String(20), default='approved')        # approved | pending
    is_deleted  = db.Column(db.Boolean, default=False, index=True)    # Soft Delete
    created_by  = db.Column(db.String(80), default='')
    created_at  = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at  = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self, admin: bool = False) -> dict:
        d = {
            'id': self.id, 'sku': self.sku, 'name': self.name,
            'unit': self.unit, 'category_id': self.category_id,
            'category_name': self.category.name if self.category else '',
            'stock': self.stock, 'min_stock': self.min_stock,
            'is_low': self.stock <= self.min_stock,
            'status': self.status, 'created_by': self.created_by,
            'created_at': self.created_at.strftime('%Y-%m-%d %H:%M'),
        }
        if admin:                         # ← 物理隔离：非管理员字典里根本不存在该键
            d['cost_price'] = self.cost_price
        return d


class Package(db.Model):
    """套餐主表（一 → 多对多 → Product）"""
    __tablename__ = 'packages'
    id          = db.Column(db.Integer, primary_key=True)
    name        = db.Column(db.String(120), nullable=False, unique=True)
    description = db.Column(db.String(300), default='')
    is_active   = db.Column(db.Boolean, default=True)
    sort_order  = db.Column(db.Integer, default=0)
    created_by  = db.Column(db.String(80), default='')
    created_at  = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at  = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    products = db.relationship(
        'Product', secondary=package_product,
        backref=db.backref('in_packages', lazy='dynamic'), lazy='joined',
    )

    def items_with_qty(self, admin: bool = False) -> list:
        rows    = db.session.execute(
            db.select(package_product).where(package_product.c.package_id == self.id)
        ).fetchall()
        qty_map = {r.product_id: r.default_qty for r in rows}
        result  = []
        for p in self.products:
            if p.is_deleted: continue
            item = p.to_dict(admin=admin)
            item['default_qty'] = qty_map.get(p.id, 1)
            result.append(item)
        return result

    def to_dict(self, admin: bool = False) -> dict:
        return {
            'id': self.id, 'name': self.name,
            'description': self.description, 'is_active': self.is_active,
            'sort_order': self.sort_order,   'created_by': self.created_by,
            'items': self.items_with_qty(admin=admin),
        }


class Transaction(db.Model):
    """
    出入库流水
    套餐批量出库：同一套餐的所有行共享 batch_id
    """
    __tablename__ = 'transactions'
    id            = db.Column(db.Integer, primary_key=True)
    batch_id      = db.Column(db.String(36), index=True, default='')   # 套餐批次 UUID
    product_id    = db.Column(db.Integer, db.ForeignKey('products.id'))
    sku           = db.Column(db.String(64),  nullable=False)
    product_name  = db.Column(db.String(200), nullable=False)
    type          = db.Column(db.String(10),  nullable=False)          # in | out
    qty           = db.Column(db.Integer, nullable=False)
    stock_after   = db.Column(db.Integer, nullable=False)
    cost_price    = db.Column(db.Float, default=0.0)                   # 仅管理员
    cost_subtotal = db.Column(db.Float, default=0.0)                   # cost × qty
    deceased_name = db.Column(db.String(100), default='')              # 逝者姓名/场次
    usage         = db.Column(db.String(300), default='')
    package_name  = db.Column(db.String(120), default='')
    remark        = db.Column(db.String(500), default='')
    operator      = db.Column(db.String(80),  nullable=False)
    is_deleted    = db.Column(db.Boolean, default=False, index=True)
    deleted_by    = db.Column(db.String(80), default='')
    deleted_at    = db.Column(db.DateTime, nullable=True)
    timestamp     = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    product       = db.relationship('Product', backref='transactions')

    def to_dict(self, admin: bool = False) -> dict:
        d = {
            'id': self.id, 'batch_id': self.batch_id,
            'sku': self.sku, 'product_name': self.product_name,
            'type': self.type, 'qty': self.qty, 'stock_after': self.stock_after,
            'deceased_name': self.deceased_name, 'usage': self.usage,
            'package_name': self.package_name,   'remark': self.remark,
            'operator': self.operator,           'is_deleted': self.is_deleted,
            'timestamp': self.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
        }
        if admin:
            d['cost_price']    = self.cost_price
            d['cost_subtotal'] = self.cost_subtotal
        return d


class AuditLog(db.Model):
    """审计日志 — append-only，永不删除"""
    __tablename__ = 'audit_logs'
    id        = db.Column(db.Integer, primary_key=True)
    user      = db.Column(db.String(80))
    is_admin  = db.Column(db.Boolean, default=False)
    action    = db.Column(db.String(80))
    target    = db.Column(db.String(200), default='')
    detail    = db.Column(db.Text, default='')
    ip        = db.Column(db.String(60), default='')
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    def to_dict(self):
        return {
            'id': self.id, 'user': self.user, 'is_admin': self.is_admin,
            'action': self.action, 'target': self.target, 'detail': self.detail,
            'ip': self.ip, 'timestamp': self.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
        }


class User(db.Model):
    __tablename__ = 'users'
    id         = db.Column(db.Integer, primary_key=True)
    username   = db.Column(db.String(80), nullable=False, unique=True)
    pw_hash    = db.Column(db.String(128), default='')
    role       = db.Column(db.String(20), default='staff')  # staff | admin
    is_active  = db.Column(db.Boolean, default=True)
    note       = db.Column(db.String(200), default='')
    created_by = db.Column(db.String(80), default='system')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    @staticmethod
    def hash(p: str) -> str:
        import hashlib
        return hashlib.sha256(p.encode()).hexdigest()

    def verify(self, p: str) -> bool:
        return self.pw_hash == self.hash(p)

    def to_dict(self):
        return {
            'id': self.id, 'username': self.username, 'role': self.role,
            'is_active': self.is_active, 'note': self.note,
            'created_by': self.created_by,
            'created_at': self.created_at.strftime('%Y-%m-%d %H:%M'),
        }
