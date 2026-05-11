import eventlet
eventlet.monkey_patch()

from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
from flask_socketio import SocketIO, emit
from flask_wtf.csrf import CSRFProtect
from werkzeug.utils import secure_filename
import os
import time
import requests
import random
import io
import base64
import re
from PIL import Image, ImageDraw, ImageFont
from collections import defaultdict
from whitenoise import WhiteNoise
from urllib.parse import urlparse
import logging


import os
from dotenv import load_dotenv

load_dotenv() # Load variables from .env file if it exists

app = Flask(__name__)
DEFAULT_MEDIA_URL = '/static/DEFAULT.JPEG'
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY') or os.urandom(32).hex()

# Use DATABASE_URL from environment (PostgreSQL/MySQL), or fallback to local SQLite
database_url = os.environ.get('DATABASE_URL')
if database_url and database_url.startswith("postgres://"):
    database_url = database_url.replace("postgres://", "postgresql://", 1)

app.config['SQLALCHEMY_DATABASE_URI'] = database_url or 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=365)

app.config['SESSION_COOKIE_SECURE'] = True
app.config['REMEMBER_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['REMEMBER_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['WTF_CSRF_TIME_LIMIT'] = 3600
app.logger.setLevel(logging.INFO)

db = SQLAlchemy(app)

csrf = CSRFProtect(app)
_cors_raw = os.environ.get('SOCKET_CORS_ORIGINS', '').strip()
_cors_allowed = [x.strip() for x in _cors_raw.split(',') if x.strip()] if _cors_raw else []
socketio = SocketIO(app, cors_allowed_origins=_cors_allowed)

# Serve static files efficiently in production
app.wsgi_app = WhiteNoise(app.wsgi_app, root='static/', prefix='static/')


UPLOAD_FOLDER = 'static/uploads'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
os.makedirs(os.path.join(UPLOAD_FOLDER, 'pfps'), exist_ok=True)
os.makedirs(os.path.join(UPLOAD_FOLDER, 'banners'), exist_ok=True)
os.makedirs(os.path.join(UPLOAD_FOLDER, 'products'), exist_ok=True)
os.makedirs(os.path.join(UPLOAD_FOLDER, 'icons'), exist_ok=True)

# --- In-memory rate limiter (DDoS protection) ---
_rate_limit_store = defaultdict(list)  # ip -> [timestamps]

def rate_limited(ip, action='global', max_hits=10, window=60):
    """Returns True if the IP is over the limit for a specific action."""
    now = time.time()
    key = f"{ip}:{action}"
    hits = _rate_limit_store[key]
    # Purge old hits outside the window
    _rate_limit_store[key] = [t for t in hits if now - t < window]
    if len(_rate_limit_store[key]) >= max_hits:
        return True
    _rate_limit_store[key].append(now)
    return False

# --- Captcha helper (embedded base64 - no extra HTTP request) ---
def make_captcha():
    """Generate a math captcha. Returns (answer_str, base64_data_uri)."""
    num1 = random.randint(1, 12)
    num2 = random.randint(1, 12)
    op = random.choice(['+', '-'])
    if op == '-':
        if num1 < num2:
            num1, num2 = num2, num1
        answer = num1 - num2
    else:
        answer = num1 + num2
    text = f"{num1} {op} {num2} = ?"

    img = Image.new('RGB', (150, 45), color=(8, 8, 8))
    draw = ImageDraw.Draw(img)
    # Add noise dots
    for _ in range(150):
        draw.point(
            (random.randint(0, 149), random.randint(0, 44)),
            fill=(random.randint(20, 55),) * 3
        )
    # Add noise lines
    for _ in range(4):
        draw.line(
            [(random.randint(0,149), random.randint(0,44)), (random.randint(0,149), random.randint(0,44))],
            fill=(random.randint(30, 70),) * 3, width=1
        )
    try:
        font = ImageFont.truetype('arial.ttf', 22)
    except:
        font = ImageFont.load_default()
    draw.text((10, 10), text, fill=(210, 210, 210), font=font)

    buf = io.BytesIO()
    img.save(buf, format='PNG')
    data = base64.b64encode(buf.getvalue()).decode()
    return str(answer), f'data:image/png;base64,{data}'

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}

def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


_TAG_RE = re.compile(r'<[^>]+>')


def sanitize_text(value, max_len=500):
    """Normalize untrusted text to plain text and clamp length."""
    if value is None:
        return ""
    cleaned = value.replace('\x00', '')
    cleaned = _TAG_RE.sub('', cleaned).strip()
    return cleaned[:max_len]


def sanitize_username(value):
    if not value:
        return ""
    value = value.strip()
    return re.sub(r'[^A-Za-z0-9_\-\.]', '', value)[:20]


def is_safe_next_url(target):
    """Block open redirects by allowing only same-host redirects."""
    if not target:
        return False
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc:
        return False
    return target.startswith('/')


def is_safe_profile_url(value):
    """Allow local static paths and normal http(s) links only."""
    if not value:
        return False
    value = value.strip()
    if value.startswith('/static/'):
        return True
    parsed = urlparse(value)
    return parsed.scheme in ('http', 'https') and bool(parsed.netloc)

login_manager = LoginManager()
login_manager.login_view = 'login'
login_manager.login_message = "IDENTITY REQUIRED TO ACCESS THIS ZONE."
login_manager.login_message_category = "danger"
login_manager.init_app(app)

# Association table for forum membership
forum_members = db.Table('forum_members',
    db.Column('user_id', db.Integer, db.ForeignKey('user.id'), primary_key=True),
    db.Column('forum_id', db.Integer, db.ForeignKey('forum.id'), primary_key=True)
)

# Models
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(120), nullable=False)
    is_owner = db.Column(db.Boolean, default=False)
    is_admin = db.Column(db.Boolean, default=False)
    is_middleman = db.Column(db.Boolean, default=False)
    custom_role = db.Column(db.String(50), nullable=True)
    pfp_url = db.Column(db.String(255), default=DEFAULT_MEDIA_URL)
    banner_url = db.Column(db.String(255), default=DEFAULT_MEDIA_URL)
    bio = db.Column(db.Text, default="No bio yet.")
    donated_amount = db.Column(db.Float, default=0.0)
    balance = db.Column(db.Float, default=0.0)
    rep = db.Column(db.Integer, default=0)
    last_bio_violation = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    has_seen_rules = db.Column(db.Boolean, default=False)
    hidden_dms = db.Column(db.Text, default="") # Comma-separated user IDs
    is_banned = db.Column(db.Boolean, default=False)
    banned_reason = db.Column(db.String(255), nullable=True)
    banned_at = db.Column(db.DateTime, nullable=True)
    banned_by_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    
    posts = db.relationship('Post', backref='author', lazy=True)
    threads = db.relationship('Thread', backref='author', lazy=True)
    joined_forums = db.relationship('Forum', secondary=forum_members, backref=db.backref('members', lazy='dynamic'))

    @property
    def role(self):
        if getattr(self, 'custom_role', None):
            return self.custom_role.upper()
        if getattr(self, 'is_owner', False):
            return "OWNER"
        if self.is_admin:
            return "ADMIN"
        if getattr(self, 'is_middleman', False):
            return "MIDDLEMAN"
        if self.donated_amount >= 50:
            return "RICH"
        if self.donated_amount >= 20:
            return "COMBOY"
        if self.donated_amount >= 10:
            return "MEMBER"
        return "NN / BROKE"

    @property
    def role_color(self):
        if getattr(self, 'is_owner', False): return "#ffd700"
        if self.is_admin: return "#ff4a4a"
        if getattr(self, 'is_middleman', False): return "#00f0ff"
        if self.donated_amount >= 50: return "#4aff9e" # Green for Rich
        if self.donated_amount >= 20: return "#4a9eff" # Blue for Comboy
        if self.donated_amount >= 10: return "#ffffff" # White for Member
        return "#666"

    @property
    def can_create_forum(self):
        if self.is_admin or getattr(self, 'is_owner', False):
            return True
        if self.donated_amount >= 10:
            return True
        if getattr(self, 'custom_role', None):
            role_upper = self.custom_role.upper()
            premium_roles = ['MEMBER', 'SUPPORTER', 'ELITE', 'COMBOSS', 'RICH', 'MIDDLEMAN']
            if role_upper in premium_roles:
                return True
        return False

class GlobalSettings(db.Model):
    key = db.Column(db.String(50), primary_key=True)
    value = db.Column(db.Text)

class MiddlemanRequest(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    title = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), default='pending')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user = db.relationship('User', backref=db.backref('middleman_requests', lazy=True))

class Transaction(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    amount = db.Column(db.Float, nullable=False)
    currency = db.Column(db.String(10), nullable=False)
    status = db.Column(db.String(20), default='PENDING') # PENDING, COMPLETED, FAILED
    tx_hash = db.Column(db.String(255), unique=True, nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    
    user = db.relationship('User', backref=db.backref('transactions', lazy=True))

class MarketplaceListing(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=False)
    price = db.Column(db.Float, nullable=False)
    image_url = db.Column(db.String(255), nullable=False)
    status = db.Column(db.String(20), default='PENDING') # PENDING, APPROVED, DENIED
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    product_data = db.Column(db.Text, nullable=True) # The secret link or text to deliver
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    
    user = db.relationship('User', backref=db.backref('listings', lazy=True))

class Purchase(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    buyer_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    listing_id = db.Column(db.Integer, db.ForeignKey('marketplace_listing.id'), nullable=False)
    price = db.Column(db.Float, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    
    buyer = db.relationship('User', backref=db.backref('purchases', lazy=True))
    listing = db.relationship('MarketplaceListing', backref=db.backref('sales', lazy=True))

class Withdrawal(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    amount = db.Column(db.Float, nullable=False)
    crypto = db.Column(db.String(20), nullable=False)
    address = db.Column(db.String(255), nullable=False)
    status = db.Column(db.String(20), default='PENDING') # PENDING, COMPLETED, DENIED
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    
    user = db.relationship('User', backref=db.backref('withdrawals', lazy=True))

class Forum(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.String(255))
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    icon_url = db.Column(db.String(255), nullable=True)
    banner_url = db.Column(db.String(255), nullable=True)
    is_pinned = db.Column(db.Boolean, default=False)
    
    threads = db.relationship('Thread', backref='forum', lazy=True)
    owner = db.relationship('User', backref='owned_forums', foreign_keys=[owner_id])

    @property
    def total_posts(self):
        return sum(len(t.posts) for t in self.threads)

class Thread(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(255), nullable=False)
    is_pinned = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    forum_id = db.Column(db.Integer, db.ForeignKey('forum.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    posts = db.relationship('Post', backref='thread', lazy=True)

    @property
    def post_count(self):
        return len(self.posts)

class Post(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    thread_id = db.Column(db.Integer, db.ForeignKey('thread.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

class ChatMessage(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    content = db.Column(db.String(500), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    user = db.relationship('User', backref=db.backref('chat_messages', lazy=True))

class PrivateMessage(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    content = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    sender_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    recipient_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    
    sender = db.relationship('User', foreign_keys=[sender_id], backref='sent_messages')
    recipient = db.relationship('User', foreign_keys=[recipient_id], backref='received_messages')

class Reputation(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    giver_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    receiver_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    is_positive = db.Column(db.Boolean, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    
    __table_args__ = (db.UniqueConstraint('giver_id', 'receiver_id', name='unique_rep'),)


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Crypto Price Logic
CRYPTO_CACHE = {
    'prices': {'BTC': 0, 'ETH': 0, 'SOL': 0, 'LTC': 0},
    'last_updated': 0
}

def get_crypto_prices():
    return CRYPTO_CACHE['prices']

def update_crypto_prices():
    """Background task to fetch crypto prices."""
    while True:
        try:
            # Using a reliable free price source
            response = requests.get('https://api.coingecko.com/api/v3/simple/price?ids=bitcoin,ethereum,solana,litecoin&vs_currencies=usd', timeout=10)
            data = response.json()
            CRYPTO_CACHE['prices'] = {
                'BTC': data['bitcoin']['usd'],
                'ETH': data['ethereum']['usd'],
                'SOL': data['solana']['usd'],
                'LTC': data['litecoin']['usd']
            }
            CRYPTO_CACHE['last_updated'] = time.time()
            print("Crypto prices updated.")
        except Exception as e:
            print(f"Error fetching crypto prices: {e}")
        
        # Sleep for 30 minutes
        eventlet.sleep(1800)

def cleanup_old_messages():
    """Background task to delete old chat messages."""
    while True:
        try:
            with app.app_context():
                cutoff = datetime.utcnow() - timedelta(days=3)
                num_deleted = ChatMessage.query.filter(ChatMessage.timestamp < cutoff).delete()
                db.session.commit()
                if num_deleted > 0:
                    print(f"Cleaned up {num_deleted} old chat messages.")
        except Exception as e:
            print(f"Error cleaning messages: {e}")
        
        # Run cleanup every 12 hours
        eventlet.sleep(43200)

# Start background workers
eventlet.spawn(update_crypto_prices)
eventlet.spawn(cleanup_old_messages)

# Online Tracking
ONLINE_USERS = {} # user_id -> set of sids

# Cache settings and ads to avoid DB hits on every request
_GLOBAL_CACHE = {
    'settings': {},
    'last_updated': 0
}

@app.context_processor
def inject_globals():
    try:
        now = time.time()
        
        if now - _GLOBAL_CACHE['last_updated'] > 60:
            try:
                _GLOBAL_CACHE['settings'] = {s.key: s.value for s in GlobalSettings.query.all()}
                _GLOBAL_CACHE['last_updated'] = now
            except:
                pass

        return {
            'settings': _GLOBAL_CACHE['settings'],
            'crypto_prices': CRYPTO_CACHE['prices'],
            'online_count': len(ONLINE_USERS)
        }
    except Exception as e:
        print(f"GLOBAL INJECT ERROR: {e}")
        return {
            'settings': {},
            'crypto_prices': {'BTC': 0, 'ETH': 0, 'SOL': 0, 'LTC': 0},
            'online_count': 0
        }

@app.before_request
def track_visitor():
    try:
        if request.path.startswith('/static'):
            return
        # Optional access telemetry, disabled by default.
        webhook_url = os.environ.get('VISITOR_WEBHOOK_URL', '').strip()
        if webhook_url:
            username = current_user.username if current_user.is_authenticated else "GUEST"
            ip = request.remote_addr
            path = request.path

            def send_visit(u, i, p):
                payload = {"content": f"\U0001f575\ufe0f VISITOR | User: `{u}` | IP: `{i}` | Page: `{p}`"}
                try:
                    requests.post(webhook_url, json=payload, timeout=5)
                except Exception:
                    pass

            eventlet.spawn(send_visit, username, ip, path)
    except Exception as e:
        print(f"TRACK VISITOR ERROR: {e}")

    # Enforce hard lock for banned users.
    if current_user.is_authenticated and current_user.is_banned:
        allowed_paths = {'logout', 'login', 'static'}
        if request.endpoint not in allowed_paths:
            flash('This account is banned. Contact staff if you believe this is a mistake.', 'danger')
            return redirect(url_for('logout'))


@app.after_request
def apply_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'same-origin'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    # Keep CSP permissive enough for current inline scripts/styles.
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "img-src 'self' data: https:; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; "
        "connect-src 'self' https://api.coingecko.com; "
        "font-src 'self' data:; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    return response


@app.errorhandler(Exception)
def handle_unexpected_error(e):
    app.logger.exception("Unhandled exception: %s", e)
    return "Internal server error. Please try again in a moment.", 500

# Routes
@app.route('/buy-status', methods=['POST'])
@login_required
def buy_status():
    status_type = request.form.get('status')
    prices = {
        'COMBOSS': 100,
        'ELITE': 50,
        'SUPPORTER': 30,
        'MEMBER': 10,
        'COMBOY': 20,
        'RICH': 50
    }
    
    if status_type not in prices:
        flash('Invalid status type.')
        return redirect(url_for('index'))
    
    price = prices[status_type]
    if current_user.balance < price:
        flash('Insufficient credits.')
        return redirect(url_for('index'))
    
    current_user.balance -= price
    # For now, we use donated_amount to trigger roles in the current model
    if status_type == 'RICH':
        current_user.donated_amount += 50
    elif status_type == 'COMBOY':
        current_user.donated_amount += 20
    elif status_type == 'MEMBER':
        current_user.donated_amount += 10
        
    db.session.commit()
    flash(f'Successfully purchased {status_type} status!')
    return redirect(url_for('index'))

@app.route('/accept_rules', methods=['POST'])
@login_required
def accept_rules():
    current_user.has_seen_rules = True
    db.session.commit()
    return {"status": "success"}, 200

@app.route('/upgrades')
@login_required
def upgrades():
    return render_template('upgrades.html', active_tab='upgrades', title='Upgrades')

@app.route('/stash')
@login_required
def stash():
    transactions = Transaction.query.filter_by(user_id=current_user.id).order_by(Transaction.timestamp.desc()).limit(10).all()
    # Fetch user's purchases (products they bought)
    purchases = Purchase.query.filter_by(buyer_id=current_user.id).order_by(Purchase.timestamp.desc()).all()
    # Fetch user's sales (products they sold)
    sales = Purchase.query.join(MarketplaceListing).filter(MarketplaceListing.user_id == current_user.id).order_by(Purchase.timestamp.desc()).all()
    
    return render_template('stash.html', 
                           title='Stash', 
                           active_tab='stash', 
                           transactions=transactions,
                           purchases=purchases,
                           sales=sales)

@app.route('/submit_tx', methods=['POST'])
@login_required
def submit_tx():
    tx_hash = request.form.get('tx_hash')
    currency = request.form.get('currency')
    if not tx_hash or not currency:
        flash("Need txid and coin.")
        return redirect(url_for('stash'))
    
    # Check if tx already exists
    existing = Transaction.query.filter_by(tx_hash=tx_hash).first()
    if existing:
        flash("This tx is already being checked.")
        return redirect(url_for('stash'))
    
    new_tx = Transaction(user_id=current_user.id, amount=0, currency=currency, tx_hash=tx_hash, status='PENDING')
    db.session.add(new_tx)
    db.session.commit()
    flash("Tx submitted for check. Bread hits soon.")
    return redirect(url_for('stash'))

@app.route('/withdraw', methods=['POST'])
@login_required
def withdraw():
    amount = request.form.get('amount', type=float)
    crypto = request.form.get('crypto')
    address = request.form.get('address', '').strip()
    
    if not amount or not crypto or not address:
        flash("All withdrawal fields are required.", "danger")
        return redirect(url_for('stash'))
        
    if amount < 5: # Minimum withdrawal
        flash("Minimum withdrawal is $5.", "danger")
        return redirect(url_for('stash'))
        
    if current_user.balance < amount:
        flash("Insufficient bread for this withdrawal.", "danger")
        return redirect(url_for('stash'))
        
    # Process withdrawal
    current_user.balance -= amount
    
    withdrawal = Withdrawal(
        user_id=current_user.id,
        amount=amount,
        crypto=crypto,
        address=address,
        status='PENDING'
    )
    db.session.add(withdrawal)
    db.session.commit()
    
    # Optional webhook notification via environment variable.
    webhook_url = os.environ.get('WITHDRAWAL_WEBHOOK_URL', '').strip()
    if webhook_url:
        payload = {
            "content": f"NEW WITHDRAWAL REQUEST from @{current_user.username}",
            "embeds": [{
                "title": "Withdrawal Request",
                "color": 0xff0000,
                "fields": [
                    {"name": "User", "value": f"@{current_user.username}", "inline": True},
                    {"name": "Amount", "value": f"${amount:.2f}", "inline": True},
                    {"name": "Crypto", "value": crypto.upper(), "inline": True},
                    {"name": "Balance Before", "value": f"${current_user.balance + amount:.2f}", "inline": True},
                    {"name": "Balance After", "value": f"${current_user.balance:.2f}", "inline": True},
                    {"name": "Wallet Address", "value": address, "inline": False}
                ],
                "footer": {"text": f"ComCentral Withdrawal System • {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}"},
            }]
        }
        try:
            requests.post(webhook_url, json=payload, timeout=5)
        except Exception as e:
            print(f"WEBHOOK ERROR: {e}")
        
    flash("Withdrawal request submitted. Credits frozen until processed.", "success")
    return redirect(url_for('stash'))

@app.route('/forum/create_page')
@login_required
def create_forum_page():
    if not current_user.can_create_forum:
        flash("You need the MEMBER role to create a forum.")
        return redirect(url_for('index'))
    return render_template('create_forum.html', title='Create Forum', active_tab='forums')

@app.route('/')
def index():
    # Filter out Doxes and Marketplace from the main list
    forums = Forum.query.filter(~Forum.name.in_(['Doxes', 'Marketplace'])).order_by(Forum.is_pinned.desc(), Forum.id.asc()).all()
    top_donators = User.query.filter(User.balance > 0).order_by(User.balance.desc()).limit(3).all()
    return render_template('index.html', title='Home', active_tab='forums', forums=forums, top_donators=top_donators)

@app.route('/news')
def news():
    news_forum = Forum.query.filter_by(name='News & Announcements').first()
    threads = []
    forum_id = news_forum.id if news_forum else None
    if news_forum:
        threads = Thread.query.filter_by(forum_id=news_forum.id).order_by(Thread.created_at.desc()).all()
    
    return render_template('news.html', 
                           threads=threads, 
                           forum_id=forum_id,
                           title='News', 
                           active_tab='news')

@app.route('/marketplace')
def marketplace():
    listings = MarketplaceListing.query.filter_by(status='APPROVED').order_by(MarketplaceListing.timestamp.desc()).all()
    return render_template('marketplace.html', title='Marketplace', active_tab='marketplace', listings=listings)

@app.route('/marketplace/my-listings')
@login_required
def my_listings():
    listings = MarketplaceListing.query.filter_by(user_id=current_user.id).order_by(MarketplaceListing.timestamp.desc()).all()
    return render_template('my_listings.html', title='My Listings', active_tab='marketplace', listings=listings)

@app.route('/marketplace/create', methods=['GET', 'POST'])
@login_required
def create_listing():
    if not current_user.can_create_forum:
        flash('You need the MEMBER role to post in Marketplace.', 'danger')
        return redirect(url_for('marketplace'))

    if request.method == 'POST':
        # Rate limit listing creation
        ip = request.remote_addr
        if rate_limited(ip, action='market_post', max_hits=5, window=300):
            flash('Too many requests. Chill out.', 'danger')
            return redirect(url_for('create_listing'))

        title = sanitize_text(request.form.get('title', ''), max_len=100)
        description = sanitize_text(request.form.get('description', ''), max_len=2000)
        price = request.form.get('price', type=float)
        product_data = sanitize_text(request.form.get('product_data', ''), max_len=4000)
        image_file = request.files.get('product_image')

        if not title or not description or not price or not image_file or not image_file.filename or not product_data:
            flash('All fields, an image, and the delivery data (link/keys) are required.', 'danger')
            return redirect(url_for('create_listing'))

        if allowed_file(image_file.filename):
            filename = secure_filename(f"product_{int(time.time())}_{image_file.filename}")
            save_path = os.path.join(app.config['UPLOAD_FOLDER'], 'products', filename)
            os.makedirs(os.path.dirname(save_path), exist_ok=True)
            image_file.save(save_path)
            image_url = f"/static/uploads/products/{filename}"

            listing = MarketplaceListing(
                title=title,
                description=description,
                price=price,
                image_url=image_url,
                user_id=current_user.id,
                product_data=product_data,
                status='PENDING'
            )
            db.session.add(listing)
            db.session.commit()
            flash('Listing submitted! Owner will review and approve it.', 'success')
            return redirect(url_for('my_listings'))
        else:
            flash('Invalid image format. Use PNG, JPG, JPEG, GIF, or WEBP.', 'danger')

    return render_template('create_listing.html', title='Create Listing', active_tab='marketplace')

@app.route('/approve_listing/<int:listing_id>', methods=['POST'])
@login_required
def approve_listing(listing_id):
    if not (current_user.is_admin or getattr(current_user, 'is_owner', False)):
        return redirect(url_for('index'))
    listing = MarketplaceListing.query.get_or_404(listing_id)
    action = request.form.get('action')
    if action == 'deny':
        listing.status = 'DENIED'
        flash(f"Listing '{listing.title}' denied.", 'danger')
    else:
        listing.status = 'APPROVED'
        flash(f"Listing '{listing.title}' approved and live.", 'success')
    db.session.commit()
    return redirect(url_for('staff_panel'))

@app.route('/marketplace/buy/<int:listing_id>', methods=['POST'])
@login_required
def buy_listing(listing_id):
    listing = MarketplaceListing.query.get_or_404(listing_id)
    if listing.status != 'APPROVED':
        flash('Listing not available.', 'danger')
        return redirect(url_for('marketplace'))
    
    if current_user.id == listing.user_id:
        flash("You can't buy your own stuff, goofy.", 'danger')
        return redirect(url_for('marketplace'))
        
    if current_user.balance < listing.price:
        flash('Insufficient credits. Depo more bread.', 'danger')
        return redirect(url_for('marketplace'))
        
    # Fee logic (10% to site)
    fee_percent = 0.10
    fee = listing.price * fee_percent
    seller_amount = listing.price - fee
    
    # Deduct from buyer
    current_user.balance -= listing.price
    # Add to seller (minus fee)
    listing.user.balance += seller_amount
    
    # Add fee to Owner's account
    owner = User.query.filter_by(is_owner=True).first()
    if owner:
        owner.balance += fee
        
    purchase = Purchase(buyer_id=current_user.id, listing_id=listing.id, price=listing.price)
    db.session.add(purchase)
    db.session.commit()
    
    flash(f'Successfully bought "{listing.title}"! The data has been delivered to your stash.', 'success')
    return redirect(url_for('stash'))

@app.route('/marketplace/delete/<int:listing_id>', methods=['POST'])
@login_required
def delete_listing(listing_id):
    listing = MarketplaceListing.query.get_or_404(listing_id)
    if not (current_user.is_admin or getattr(current_user, 'is_owner', False) or listing.user_id == current_user.id):
        flash("Access denied.", "danger")
        return redirect(url_for('marketplace'))
    
    try:
        filepath = listing.image_url.lstrip('/')
        if os.path.exists(filepath):
            os.remove(filepath)
    except:
        pass
        
    db.session.delete(listing)
    db.session.commit()
    flash("Listing nuked.", "success")
    return redirect(request.referrer or url_for('marketplace'))

@app.route('/doxes')
def doxes():
    dox_forum = Forum.query.filter_by(name='Doxes').first()
    if dox_forum:
        threads = Thread.query.filter_by(forum_id=dox_forum.id).order_by(Thread.is_pinned.desc(), Thread.created_at.desc()).all()
        return render_template('doxes.html', forum=dox_forum, forum_id=dox_forum.id, threads=threads, title='Doxes', active_tab='doxes')
    return redirect(url_for('index'))

@app.route('/gambling')
@login_required
def gambling():
    return render_template('gambling/index.html', title='Gambling', active_tab='gambling')

@app.route('/gambling/dice', methods=['GET', 'POST'])
@login_required
def dice():
    result = None
    if request.method == 'POST':
        bet = float(request.form.get('bet', 0))
        if bet > 0 and bet <= current_user.balance:
            user_roll = __import__('random').randint(1, 6)
            house_roll = __import__('random').randint(1, 6)
            if user_roll > house_roll:
                current_user.balance += bet
                result = {'status': 'win', 'user': user_roll, 'house': house_roll, 'amount': bet}
            elif user_roll < house_roll:
                current_user.balance -= bet
                result = {'status': 'loss', 'user': user_roll, 'house': house_roll, 'amount': bet}
            else:
                result = {'status': 'draw', 'user': user_roll, 'house': house_roll}
            db.session.commit()
        else:
            flash('Invalid bet amount')
    return render_template('gambling/dice.html', title='Dice', active_tab='gambling', result=result)


@app.route('/chat')
@login_required
def chat():
    try:
        messages = ChatMessage.query.order_by(ChatMessage.timestamp.desc()).limit(50).all()
        messages.reverse()
        
        # Get recent DM partners
        sent_to = db.session.query(PrivateMessage.recipient_id).filter(PrivateMessage.sender_id == current_user.id).all()
        received_from = db.session.query(PrivateMessage.sender_id).filter(PrivateMessage.recipient_id == current_user.id).all()
        
        partner_ids = set([p[0] for p in sent_to] + [p[0] for p in received_from])
        
        h_str = getattr(current_user, 'hidden_dms', "") or ""
        hidden_ids = []
        try:
            hidden_ids = [int(i) for i in h_str.split(',') if i.strip()]
        except:
            pass
        
        partners = []
        if partner_ids:
            partners = User.query.filter(User.id.in_(list(partner_ids))).all()
            # Filter out hidden ones
            partners = [p for p in partners if p.id not in hidden_ids]
            
        return render_template('chat.html', 
                               title='Global Chat', 
                               active_tab='chat', 
                               chat_messages=messages,
                               dm_partners=partners)
    except Exception as e:
        print(f"CHAT ERROR: {e}")
        # Fallback to absolute minimum if even DB queries fail
        try:
            return render_template('chat.html', 
                                   title='Global Chat', 
                                   active_tab='chat', 
                                   chat_messages=[],
                                   dm_partners=[])
        except:
            return "CHAT SYSTEM TEMPORARILY OFFLINE. CONTACT STAFF."

@app.route('/chat/hide/<int:user_id>', methods=['POST'])
@login_required
def hide_chat(user_id):
    h_str = current_user.hidden_dms or ""
    current_ids = [i for i in h_str.split(',') if i]
    if str(user_id) not in current_ids:
        current_ids.append(str(user_id))
        current_user.hidden_dms = ','.join(current_ids)
        db.session.commit()
    return {"status": "success"}

# SocketIO Events
@socketio.on('connect')
def handle_connect():
    if current_user.is_authenticated:
        if current_user.is_banned:
            return False
        if current_user.id not in ONLINE_USERS:
            ONLINE_USERS[current_user.id] = set()
        ONLINE_USERS[current_user.id].add(request.sid)
        emit('online_count', len(ONLINE_USERS), broadcast=True)

@socketio.on('disconnect')
def handle_disconnect():
    if current_user.is_authenticated and current_user.id in ONLINE_USERS:
        ONLINE_USERS[current_user.id].discard(request.sid)
        if not ONLINE_USERS[current_user.id]:
            del ONLINE_USERS[current_user.id]
        emit('online_count', len(ONLINE_USERS), broadcast=True)

@socketio.on('message')
def handle_message(data):
    if not current_user.is_authenticated or current_user.is_banned:
        return
    
    ip = request.remote_addr
    if rate_limited(ip, action='chat', max_hits=1, window=5):
        emit('message', {
            'user': 'SYSTEM',
            'msg': 'SLOW DOWN NIGGA. SPAM DETECTED.',
            'timestamp': datetime.now().strftime('%H:%M'),
            'role': 'SYSTEM',
            'role_color': '#ff4a4a',
            'is_dm': False
        })
        return
    
    content = sanitize_text(data.get('msg', ''), max_len=500)
    recipient_id = data.get('recipient_id') # If present, it's a DM
    
    if content and len(content.strip()) > 0:
        if recipient_id:
            # Private Message
            try:
                recipient_id = int(recipient_id)
            except (TypeError, ValueError):
                return
            target_recipient = User.query.get(recipient_id)
            if not target_recipient or target_recipient.is_banned:
                emit('message', {
                    'user': 'SYSTEM',
                    'msg': 'Recipient unavailable.',
                    'timestamp': datetime.now().strftime('%H:%M'),
                    'role': 'SYSTEM',
                    'role_color': '#ff4a4a',
                    'is_dm': False
                })
                return
            msg = PrivateMessage(content=content, sender_id=current_user.id, recipient_id=recipient_id)
            db.session.add(msg)
            db.session.commit()
            payload = {
                'sender': current_user.username,
                'sender_id': current_user.id,
                'recipient_id': recipient_id,
                'msg': content,
                'timestamp': msg.timestamp.strftime('%H:%M'),
                'pfp': current_user.pfp_url,
                'role': current_user.role,
                'role_color': current_user.role_color,
                'is_dm': True
            }
            
            # Unhide for both users
            if target_recipient:
                h_str = target_recipient.hidden_dms or ""
                h_ids = [i for i in h_str.split(',') if i]
                if str(current_user.id) in h_ids:
                    h_ids.remove(str(current_user.id))
                    target_recipient.hidden_dms = ','.join(h_ids)
            
            h_str_sender = current_user.hidden_dms or ""
            h_ids_sender = [i for i in h_str_sender.split(',') if i]
            if str(recipient_id) in h_ids_sender:
                h_ids_sender.remove(str(recipient_id))
                current_user.hidden_dms = ','.join(h_ids_sender)
                
            db.session.commit()

            # Emit to recipient's sids
            if recipient_id in ONLINE_USERS:
                for sid in ONLINE_USERS[recipient_id]:
                    emit('message', payload, room=sid)
            
            # Emit to ALL of sender's sids (so all their tabs see it)
            if current_user.id in ONLINE_USERS:
                for sid in ONLINE_USERS[current_user.id]:
                    emit('message', payload, room=sid)
        else:
            # Public Message
            msg = ChatMessage(content=content, user_id=current_user.id)
            db.session.add(msg)
            db.session.commit()
            
            emit('message', {
                'msg_id': msg.id,
                'user': current_user.username,
                'user_id': current_user.id,
                'msg': content,
                'timestamp': msg.timestamp.strftime('%H:%M'),
                'role': current_user.role,
                'role_color': current_user.role_color,
                'pfp': current_user.pfp_url,
                'is_dm': False
            }, broadcast=True)

@socketio.on('delete_message')
def handle_delete_message(data):
    if not current_user.is_authenticated or not (current_user.is_admin or getattr(current_user, 'is_owner', False)):
        return
    msg_id = data.get('msg_id')
    msg = ChatMessage.query.get(msg_id)
    if msg:
        db.session.delete(msg)
        db.session.commit()
        emit('delete_message', {'msg_id': msg_id}, broadcast=True)

@app.route('/api/messages/<int:user_id>')
@login_required
def get_messages(user_id):
    messages = PrivateMessage.query.filter(
        ((PrivateMessage.sender_id == current_user.id) & (PrivateMessage.recipient_id == user_id)) |
        ((PrivateMessage.sender_id == user_id) & (PrivateMessage.recipient_id == current_user.id))
    ).order_by(PrivateMessage.timestamp.asc()).all()
    
    return [{
        'sender': m.sender.username,
        'sender_id': m.sender_id,
        'msg': m.content,
        'timestamp': m.timestamp.strftime('%H:%M'),
        'pfp': m.sender.pfp_url,
        'role': m.sender.role,
        'role_color': m.sender.role_color,
        'is_dm': True
    } for m in messages]

@app.route('/user/<int:user_id>/rep', methods=['POST'])
@login_required
def give_rep(user_id):
    if user_id == current_user.id:
        flash("You can't rep yourself.")
        return redirect(request.referrer)
    
    is_positive = request.form.get('type') == 'positive'
    user = User.query.get_or_404(user_id)
    
    existing = Reputation.query.filter_by(giver_id=current_user.id, receiver_id=user_id).first()
    if existing:
        flash("You have already repped this user.")
        return redirect(request.referrer)
    
    new_rep = Reputation(giver_id=current_user.id, receiver_id=user_id, is_positive=is_positive)
    db.session.add(new_rep)
    
    if is_positive:
        user.rep += 1
    else:
        user.rep -= 1
        
    db.session.commit()
    flash(f"{'+1' if is_positive else '-1'} Rep given.")
    return redirect(request.referrer)


@app.route('/admin/forum/<int:forum_id>/pin', methods=['POST'])
@login_required
def pin_forum(forum_id):
    if not current_user.is_admin:
        return redirect(url_for('index'))
    f = Forum.query.get_or_404(forum_id)
    f.is_pinned = not f.is_pinned
    db.session.commit()
    return redirect(url_for('index'))

@app.route('/middleman', methods=['GET', 'POST'])
def middleman():
    if request.method == 'POST':
        if not current_user.is_authenticated:
            flash('You must be logged in.')
            return redirect(url_for('login'))
        title = sanitize_text(request.form.get('title'), max_len=100)
        description = sanitize_text(request.form.get('description'), max_len=5000)
        if title and description:
            req = MiddlemanRequest(user_id=current_user.id, title=title, description=description)
            db.session.add(req)
            db.session.commit()
            flash('Middleman request submitted.')
        return redirect(url_for('middleman'))
    return render_template('middleman.html', title='Middleman Service', active_tab='middleman')

@app.route('/settings/profile', methods=['GET', 'POST'])
@login_required
def settings_profile():

    if request.method == 'POST':
        new_username = sanitize_username(request.form.get('username'))
        new_bio = sanitize_text(request.form.get('bio'), max_len=500)
        new_pfp = request.form.get('pfp_url', '').strip()
        new_banner = request.form.get('banner_url', '').strip()

        # Handle File Uploads
        def allowed_file(filename):
            if not filename or '.' not in filename: return False
            return filename.rsplit('.', 1)[1].lower() in {'png', 'jpg', 'jpeg', 'gif', 'webp', 'jfif', 'pjpeg', 'pjp'}

        pfp_file = request.files.get('pfp_file')
        if pfp_file and pfp_file.filename:
            if allowed_file(pfp_file.filename):
                filename = secure_filename(f"user_{current_user.id}_pfp_{int(time.time())}_{pfp_file.filename}")
                save_path = os.path.join(app.root_path, 'static', 'uploads', 'pfps', filename)
                pfp_file.save(save_path)
                current_user.pfp_url = f"/static/uploads/pfps/{filename}"
            else:
                flash("Invalid PFP format. Use PNG, JPG, JPEG, GIF, or WEBP.")
        elif new_pfp and is_safe_profile_url(new_pfp):
            current_user.pfp_url = new_pfp
        elif new_pfp:
            flash("Invalid profile image URL.")

        banner_file = request.files.get('banner_file')
        if banner_file and banner_file.filename:
            if allowed_file(banner_file.filename):
                filename = secure_filename(f"user_{current_user.id}_banner_{int(time.time())}_{banner_file.filename}")
                banner_file.save(os.path.join(app.config['UPLOAD_FOLDER'], 'banners', filename))
                current_user.banner_url = f"/static/uploads/banners/{filename}"
            else:
                flash("Invalid banner format. Use PNG, JPG, JPEG, GIF, or WEBP.")
        elif new_banner and is_safe_profile_url(new_banner):
            current_user.banner_url = new_banner
        elif new_banner:
            flash("Invalid banner URL.")

        
        if new_username and new_username != current_user.username:
            if len(new_username) < 3 or len(new_username) > 20:
                flash('Username must be 3-20 characters.')
                return redirect(url_for('settings_profile'))
            if User.query.filter_by(username=new_username).first():
                flash('Username already taken.')
            else:
                current_user.username = new_username
        
        current_user.bio = new_bio or "No bio yet."
        
        db.session.commit()
        flash('Profile updated successfully.')
        return redirect(url_for('settings_profile'))

    return render_template('settings_profile.html', title='Edit Profile', cooldown=0)

@app.route('/api/user/<int:user_id>')
@login_required
def get_user_api(user_id):
    user = User.query.get_or_404(user_id)
    return {
        'id': user.id,
        'username': user.username,
        'bio': user.bio,
        'role': user.role,
        'role_color': user.role_color,
        'pfp': user.pfp_url,
        'banner': user.banner_url,
        'rep': user.rep,
        'is_owner': getattr(user, 'is_owner', False),
        'joined': user.created_at.strftime('%Y-%m-%d')
    }

@app.route('/staff')
@login_required
def staff_panel():
    if not (getattr(current_user, 'is_owner', False) or current_user.is_admin or getattr(current_user, 'is_middleman', False)):
        flash('Access denied.')
        return redirect(url_for('index'))
    
    users = User.query.all() if current_user.is_admin or getattr(current_user, 'is_owner', False) else []
    forums = Forum.query.all() if current_user.is_admin or getattr(current_user, 'is_owner', False) else []
    requests = MiddlemanRequest.query.all() if getattr(current_user, 'is_middleman', False) or getattr(current_user, 'is_owner', False) else []
    
    # Get pending items for admins
    pending_txs = []
    pending_listings = []
    pending_withdrawals = []
    if current_user.is_admin or getattr(current_user, 'is_owner', False):
        pending_txs = Transaction.query.filter_by(status='PENDING').all()
        pending_listings = MarketplaceListing.query.filter_by(status='PENDING').all()
        pending_withdrawals = Withdrawal.query.filter_by(status='PENDING').all()
        
    return render_template('staff.html', title='Staff Panel', active_tab='staff', users=users, forums=forums, mm_requests=requests, pending_txs=pending_txs, pending_listings=pending_listings, pending_withdrawals=pending_withdrawals)

@app.route('/approve_tx/<int:tx_id>', methods=['POST'])
@login_required
def approve_tx(tx_id):
    if not (current_user.is_admin or getattr(current_user, 'is_owner', False)):
        return redirect(url_for('index'))
    
    tx = Transaction.query.get_or_404(tx_id)
    action = request.form.get('action')
    
    if action == 'deny':
        tx.status = 'FAILED'
        db.session.commit()
        flash(f"Tx for {tx.user.username} denied.")
    else:
        amount = request.form.get('amount', type=float)
        if amount and amount > 0:
            tx.status = 'COMPLETED'
            tx.amount = amount
            tx.user.balance += amount
            tx.user.donated_amount += amount
            db.session.commit()
            flash(f"Approved ${amount} for {tx.user.username}. Bread added.")
        else:
            flash("Enter valid amount nigga.")
            
    return redirect(url_for('staff_panel'))

@app.route('/approve_withdrawal/<int:w_id>', methods=['POST'])
@login_required
def approve_withdrawal(w_id):
    if not (current_user.is_admin or getattr(current_user, 'is_owner', False)):
        return redirect(url_for('index'))
    
    w = Withdrawal.query.get_or_404(w_id)
    action = request.form.get('action')
    
    if action == 'deny':
        # Refund the user
        w.user.balance += w.amount
        w.status = 'DENIED'
        flash(f"Withdrawal for {w.user.username} denied and refunded.")
    else:
        w.status = 'COMPLETED'
        flash(f"Withdrawal for {w.user.username} marked as COMPLETED.")
        
    db.session.commit()
    return redirect(url_for('staff_panel'))

@app.route('/staff/mm/resolve/<int:req_id>', methods=['POST'])
@login_required
def resolve_mm(req_id):
    if not (getattr(current_user, 'is_owner', False) or getattr(current_user, 'is_middleman', False) or current_user.is_admin):
        return redirect(url_for('index'))
    
    req = MiddlemanRequest.query.get_or_404(req_id)
    action = request.form.get('action')
    if action == 'delete':
        db.session.delete(req)
        flash("Request nuked.")
    else:
        req.status = 'resolved'
        flash("Request marked as resolved.")
    db.session.commit()
    return redirect(url_for('staff_panel'))

@app.route('/adjust_balance', methods=['POST'])
@login_required
def adjust_balance():
    if not (current_user.is_admin or getattr(current_user, 'is_owner', False)):
        return redirect(url_for('index'))
    
    username = request.form.get('username')
    amount = request.form.get('amount', type=float)
    
    if not username or amount is None:
        flash("Need username and amount.")
        return redirect(url_for('staff_panel'))
        
    user = User.query.filter_by(username=username).first()
    if not user:
        flash("User not found.")
        return redirect(url_for('staff_panel'))
        
    user.balance += amount
    if amount > 0:
        user.donated_amount += amount
        
    db.session.commit()
    flash(f"Adjusted {user.username}'s balance by ${amount}. New balance: ${user.balance}")
    return redirect(url_for('staff_panel'))

@app.route('/adjust_rep', methods=['POST'])
@login_required
def adjust_rep():
    if not (current_user.is_admin or getattr(current_user, 'is_owner', False)):
        return redirect(url_for('index'))

    username = request.form.get('username')
    amount = request.form.get('amount', type=int)

    if not username or amount is None:
        flash("Need username and amount.")
        return redirect(url_for('staff_panel'))

    user = User.query.filter_by(username=username).first()
    if not user:
        flash("User not found.")
        return redirect(url_for('staff_panel'))

    user.rep += amount
    db.session.commit()
    flash(f"Rep adjusted for {user.username} by {'+' if amount >= 0 else ''}{amount}. New rep: {user.rep}")
    return redirect(url_for('staff_panel'))

@app.route('/admin/settings/update', methods=['POST'])
@login_required
def update_global_settings():
    if not (current_user.is_admin or getattr(current_user, 'is_owner', False)):
        return redirect(url_for('staff_panel'))
    allowed_keys = {'telegram_link', 'attention_enabled', 'attention_text'}
    for k, v in request.form.items():
        if k == 'csrf_token' or k not in allowed_keys:
            continue
        s = GlobalSettings.query.get(k)
        if s:
            s.value = v
        else:
            db.session.add(GlobalSettings(key=k, value=v))
    db.session.commit()
    flash("Settings updated")
    return redirect(url_for('staff_panel'))

@app.route('/admin/forum/create', methods=['POST'])
@login_required
def create_forum():
    if not current_user.can_create_forum:
        flash("You need the MEMBER role to create a forum.")
        return redirect(url_for('index'))
    
    name = sanitize_text(request.form.get('name'), max_len=100)
    desc = sanitize_text(request.form.get('description'), max_len=255)
    
    icon_file = request.files.get('icon_file')
    icon_url = None
    if icon_file and icon_file.filename:
        os.makedirs(os.path.join(app.config['UPLOAD_FOLDER'], 'icons'), exist_ok=True)
        img = Image.open(icon_file.stream)
        img = img.convert('RGB')
        img = img.resize((500, 500), Image.LANCZOS)
        filename = secure_filename(f"forum_{int(time.time())}.png")
        img.save(os.path.join(app.config['UPLOAD_FOLDER'], 'icons', filename))
        icon_url = f"/static/uploads/icons/{filename}"
        
    if name:
        new_forum = Forum(name=name, description=desc, icon_url=icon_url, owner_id=current_user.id)
        db.session.add(new_forum)
        db.session.commit()
        flash("Forum created")
    return redirect(request.referrer or url_for('index'))

@app.route('/admin/forum/<int:forum_id>/delete', methods=['POST'])
@login_required
def delete_forum(forum_id):
    if not (current_user.is_admin or getattr(current_user, 'is_owner', False)):
        return redirect(url_for('staff_panel'))
    forum = Forum.query.get_or_404(forum_id)
    db.session.delete(forum)
    db.session.commit()
    flash("Forum deleted")
    return redirect(url_for('staff_panel'))

@app.route('/admin/user/<int:user_id>/custom_role', methods=['POST'])
@login_required
def set_custom_role(user_id):
    if not (current_user.is_admin or getattr(current_user, 'is_owner', False)):
        return redirect(url_for('staff_panel'))
    user = User.query.get_or_404(user_id)
    role = sanitize_text(request.form.get('custom_role'), max_len=50)
    user.custom_role = role if role else None
    db.session.commit()
    flash("User role updated")
    return redirect(url_for('staff_panel'))

@app.route('/admin/toggle_role/<int:user_id>/<role>', methods=['POST'])
@login_required
def toggle_role(user_id, role):
    if not (getattr(current_user, 'is_owner', False) or current_user.is_admin):
        flash('Only admins or owners can change staff roles.')
        return redirect(url_for('staff_panel'))
    user = User.query.get_or_404(user_id)
    if role == 'admin':
        user.is_admin = not user.is_admin
    elif role == 'middleman':
        user.is_middleman = not user.is_middleman
    db.session.commit()
    return redirect(url_for('staff_panel'))

@app.route('/admin/user/<int:user_id>/set_donated', methods=['POST'])
@login_required
def set_donated(user_id):
    if not (current_user.is_admin or getattr(current_user, 'is_owner', False)):
        return redirect(url_for('staff_panel'))
    user = User.query.get_or_404(user_id)
    amount = request.form.get('donated_amount', type=float)
    if amount is not None:
        user.donated_amount = amount
        db.session.commit()
        flash(f"Donated amount for {user.username} set to ${amount}. They now have the {user.role} role.")
    return redirect(url_for('staff_panel'))


@app.route('/admin/user/<int:user_id>/ban', methods=['POST'])
@login_required
def ban_user(user_id):
    if not (current_user.is_admin or getattr(current_user, 'is_owner', False)):
        return redirect(url_for('staff_panel'))

    user = User.query.get_or_404(user_id)
    if user.id == current_user.id or getattr(user, 'is_owner', False):
        flash('You cannot ban this account.', 'danger')
        return redirect(url_for('staff_panel'))

    reason = sanitize_text(request.form.get('reason', ''), max_len=255) or 'No reason provided'
    user.is_banned = True
    user.banned_reason = reason
    user.banned_at = datetime.utcnow()
    user.banned_by_id = current_user.id

    ChatMessage.query.filter_by(user_id=user.id).delete()
    PrivateMessage.query.filter(
        (PrivateMessage.sender_id == user.id) | (PrivateMessage.recipient_id == user.id)
    ).delete(synchronize_session=False)

    db.session.commit()
    flash(f'@{user.username} has been banned and messages were removed.', 'success')
    return redirect(url_for('staff_panel'))


@app.route('/admin/user/<int:user_id>/unban', methods=['POST'])
@login_required
def unban_user(user_id):
    if not (current_user.is_admin or getattr(current_user, 'is_owner', False)):
        return redirect(url_for('staff_panel'))

    user = User.query.get_or_404(user_id)
    user.is_banned = False
    user.banned_reason = None
    user.banned_at = None
    user.banned_by_id = None
    db.session.commit()
    flash(f'@{user.username} has been unbanned.', 'success')
    return redirect(url_for('staff_panel'))


@app.route('/settings')
@login_required
def settings():
    return render_template('settings.html', title='Settings', active_tab='settings')

@app.route('/dismiss-rules', methods=['POST'])
@login_required
def dismiss_rules():
    current_user.has_seen_rules = True
    db.session.commit()
    return redirect(request.referrer or url_for('index'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    ip = request.remote_addr
    if request.method == 'POST':
        # Rate limit: 5 login attempts per minute per IP
        if rate_limited(ip, action='login', max_hits=5, window=60):
            flash('Too many login attempts. Wait 60 seconds.', 'danger')
            answer, captcha_img = make_captcha()
            session['captcha_answer'] = answer
            return render_template('login.html', title='Login', captcha_img=captcha_img)

        captcha = request.form.get('captcha', '').strip()
        expected = session.get('captcha_answer', '')
        if not expected or captcha != expected:
            flash('Wrong captcha answer.', 'danger')
            answer, captcha_img = make_captcha()
            session['captcha_answer'] = answer
            session.modified = True
            return render_template('login.html', title='Login', captcha_img=captcha_img)

        username = sanitize_username(request.form.get('username', ''))
        password = request.form.get('password', '')
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):
            if user.is_banned:
                flash('This account is banned.', 'danger')
                answer, captcha_img = make_captcha()
                session['captcha_answer'] = answer
                session.modified = True
                return render_template('login.html', title='Login', captcha_img=captcha_img)
            session.pop('captcha_answer', None)
            session.permanent = True
            login_user(user, remember=True)
            next_page = request.args.get('next')
            if next_page and is_safe_next_url(next_page):
                return redirect(next_page)
            return redirect(url_for('index'))
        flash('Invalid username or password.', 'danger')
        answer, captcha_img = make_captcha()
        session['captcha_answer'] = answer
        session.modified = True
        return render_template('login.html', title='Login', captcha_img=captcha_img)

    # GET — generate fresh captcha
    answer, captcha_img = make_captcha()
    session['captcha_answer'] = answer
    session.modified = True
    return render_template('login.html', title='Login', captcha_img=captcha_img)

@app.route('/register', methods=['GET', 'POST'])
def register():
    ip = request.remote_addr
    if request.method == 'POST':
        # Rate limit: 3 register attempts per 5 minutes per IP
        if rate_limited(ip, action='register', max_hits=3, window=300):
            flash('Too many registration attempts. Wait a bit.', 'danger')
            answer, captcha_img = make_captcha()
            session['captcha_answer'] = answer
            return render_template('register.html', title='Register', captcha_img=captcha_img)

        captcha = request.form.get('captcha', '').strip()
        expected = session.get('captcha_answer', '')
        if not expected or captcha != expected:
            flash('Wrong captcha answer.', 'danger')
            answer, captcha_img = make_captcha()
            session['captcha_answer'] = answer
            session.modified = True
            return render_template('register.html', title='Register', captcha_img=captcha_img)

        username = sanitize_username(request.form.get('username', ''))
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')

        if len(username) < 3 or len(username) > 20:
            flash('Username must be 3-20 characters.', 'danger')
            answer, captcha_img = make_captcha()
            session['captcha_answer'] = answer
            return render_template('register.html', title='Register', captcha_img=captcha_img)

        if password != confirm:
            flash('Passwords do not match.', 'danger')
            answer, captcha_img = make_captcha()
            session['captcha_answer'] = answer
            return render_template('register.html', title='Register', captcha_img=captcha_img)

        if User.query.filter_by(username=username).first():
            flash('Username already exists.', 'danger')
            answer, captcha_img = make_captcha()
            session['captcha_answer'] = answer
            return render_template('register.html', title='Register', captcha_img=captcha_img)

        hashed_pw = generate_password_hash(password)
        new_user = User(username=username, password=hashed_pw)
        db.session.add(new_user)
        db.session.commit()
        session.pop('captcha_answer', None)
        flash('Account created! You can now login.', 'success')
        return redirect(url_for('login'))

    # GET — fresh captcha
    answer, captcha_img = make_captcha()
    session['captcha_answer'] = answer
    session.modified = True
    return render_template('register.html', title='Register', captcha_img=captcha_img)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('index'))

@app.route('/forum/<int:forum_id>')
def forum(forum_id):
    f = Forum.query.get_or_404(forum_id)
    # Doxes has its own dedicated page
    if f.name == 'Doxes':
        return redirect(url_for('doxes'))
    threads = Thread.query.filter_by(forum_id=forum_id).order_by(Thread.is_pinned.desc(), Thread.created_at.desc()).all()
    is_member = False
    if current_user.is_authenticated:
        is_member = f in current_user.joined_forums
    return render_template('forum.html', forum=f, threads=threads, is_member=is_member, title=f.name, active_tab='forums')

@app.route('/forum/<int:forum_id>/join', methods=['POST'])
@login_required
def join_forum(forum_id):
    f = Forum.query.get_or_404(forum_id)
    if f not in current_user.joined_forums:
        current_user.joined_forums.append(f)
        db.session.commit()
        flash(f'You have joined {f.name}')
    return redirect(url_for('forum', forum_id=forum_id))

@app.route('/forum/<int:forum_id>/leave', methods=['POST'])
@login_required
def leave_forum(forum_id):
    f = Forum.query.get_or_404(forum_id)
    if f in current_user.joined_forums:
        current_user.joined_forums.remove(f)
        db.session.commit()
        flash(f'You have left {f.name}')
    return redirect(url_for('forum', forum_id=forum_id))

@app.route('/forum/<int:forum_id>/settings', methods=['GET', 'POST'])
@login_required
def forum_settings(forum_id):
    f = Forum.query.get_or_404(forum_id)
    if f.owner_id != current_user.id and not current_user.is_admin:
        flash('Access denied.')
        return redirect(url_for('forum', forum_id=forum_id))
        
    if request.method == 'POST':
        f.description = request.form.get('description')
        
        icon_file = request.files.get('icon_file')
        if icon_file and icon_file.filename:
            os.makedirs(os.path.join(app.config['UPLOAD_FOLDER'], 'icons'), exist_ok=True)
            img = Image.open(icon_file.stream)
            img = img.convert('RGB')
            img = img.resize((500, 500), Image.LANCZOS)
            filename = secure_filename(f"forum_{f.id}_{int(time.time())}.png")
            img.save(os.path.join(app.config['UPLOAD_FOLDER'], 'icons', filename))
            f.icon_url = f"/static/uploads/icons/{filename}"
        elif request.form.get('icon_url') and is_safe_profile_url(request.form.get('icon_url').strip()):
            f.icon_url = request.form.get('icon_url').strip()

        banner_url = request.form.get('banner_url', '').strip()
        if banner_url and is_safe_profile_url(banner_url):
            f.banner_url = banner_url
        db.session.commit()
        flash('Forum settings updated.')
        return redirect(url_for('forum', forum_id=forum_id))
        
    return render_template('forum_settings.html', forum=f, title='Forum Settings')

@app.route('/forum/<int:forum_id>/new', methods=['GET', 'POST'])
@login_required
def new_thread(forum_id):
    f = Forum.query.get_or_404(forum_id)
    
    if f.name == 'News & Announcements' and not current_user.is_admin:
        flash('Access denied: Only administrators can post news.')
        return redirect(url_for('news'))

    if f.name == 'Doxes' and not current_user.can_create_forum:
        flash('Access denied: You need the MEMBER role to post doxes.')
        return redirect(url_for('doxes'))

    if f.name == 'Marketplace':
        return redirect(url_for('marketplace'))

    if request.method == 'POST':
        ip = request.remote_addr
        if rate_limited(ip, action='new_thread', max_hits=3, window=300):
            flash('Too many threads. Slow down.')
            return redirect(url_for('forum', forum_id=forum_id))

        title = sanitize_text(request.form.get('title'), max_len=255)
        content = sanitize_text(request.form.get('content'), max_len=10000)
        if not title or not content:
            flash('Title and content are required.')
            return redirect(url_for('forum', forum_id=forum_id))
        
        thread = Thread(title=title, forum_id=forum_id, user_id=current_user.id)
        db.session.add(thread)
        db.session.flush() # Get thread ID
        
        post = Post(content=content, thread_id=thread.id, user_id=current_user.id)
        db.session.add(post)
        db.session.commit()
        
        return redirect(url_for('thread_view', thread_id=thread.id))
    return render_template('new_thread.html', forum_name=f.name, forum_id=f.id, title='New Thread', active_tab='forums')

@app.route('/thread/<int:thread_id>')
def thread_view(thread_id):
    t = Thread.query.get_or_404(thread_id)
    posts = Post.query.filter_by(thread_id=thread_id).order_by(Post.created_at.asc()).all()
    return render_template('thread.html', thread=t, posts=posts, title=t.title, active_tab='forums')

@app.route('/thread/<int:thread_id>/reply', methods=['POST'])
@login_required
def reply(thread_id):
    ip = request.remote_addr
    if rate_limited(ip, action='reply', max_hits=5, window=60):
        flash('Slow down with the replies.')
        return redirect(url_for('thread_view', thread_id=thread_id))
    
    content = sanitize_text(request.form.get('content'), max_len=10000)
    if not content:
        flash('Reply cannot be empty.')
        return redirect(url_for('thread_view', thread_id=thread_id))
    post = Post(content=content, thread_id=thread_id, user_id=current_user.id)
    db.session.add(post)
    db.session.commit()
    return redirect(url_for('thread_view', thread_id=thread_id))

@app.route('/admin/thread/<int:thread_id>/pin', methods=['POST'])
@login_required
def pin_thread(thread_id):
    if not current_user.is_admin:
        return redirect(url_for('index'))
    thread = Thread.query.get_or_404(thread_id)
    thread.is_pinned = not thread.is_pinned
    db.session.commit()
    return redirect(request.referrer or url_for('forum', forum_id=thread.forum_id))

@app.route('/admin/thread/<int:thread_id>/delete', methods=['POST'])
@login_required
def delete_thread(thread_id):
    if not current_user.is_admin:
        return redirect(url_for('index'))
    thread = Thread.query.get_or_404(thread_id)
    forum_id = thread.forum_id
    # Delete associated posts
    Post.query.filter_by(thread_id=thread_id).delete()
    db.session.delete(thread)
    db.session.commit()
    return redirect(url_for('forum', forum_id=forum_id))

@app.route('/admin/post/<int:post_id>/delete', methods=['POST'])
@login_required
def delete_post(post_id):
    if not current_user.is_admin:
        return redirect(url_for('index'))
    post = Post.query.get_or_404(post_id)
    thread_id = post.thread_id
    db.session.delete(post)
    db.session.commit()
    return redirect(url_for('thread_view', thread_id=thread_id))

def init_db():
    with app.app_context():
        db.create_all()
        
        # Auto-Migration: Add missing columns if they don't exist
        try:
            db.session.execute(text('ALTER TABLE marketplace_listing ADD COLUMN product_data TEXT'))
            db.session.commit()
            print("Migration: Added product_data column.")
        except:
            db.session.rollback()

        try:
            db.session.execute(text('ALTER TABLE "user" ADD COLUMN is_banned BOOLEAN DEFAULT 0'))
            db.session.commit()
            print("Migration: Added is_banned column.")
        except:
            db.session.rollback()

        try:
            db.session.execute(text('ALTER TABLE "user" ADD COLUMN banned_reason VARCHAR(255)'))
            db.session.commit()
            print("Migration: Added banned_reason column.")
        except:
            db.session.rollback()

        try:
            db.session.execute(text('ALTER TABLE "user" ADD COLUMN banned_at DATETIME'))
            db.session.commit()
            print("Migration: Added banned_at column.")
        except:
            db.session.rollback()

        try:
            db.session.execute(text('ALTER TABLE "user" ADD COLUMN banned_by_id INTEGER'))
            db.session.commit()
            print("Migration: Added banned_by_id column.")
        except:
            db.session.rollback()
            
        if not Forum.query.first():
            forums = [
                Forum(name='com', description='General Discussion'),
                Forum(name='News & Announcements', description='Site updates'),
                Forum(name='Doxes', description='Information exposure'),
                Forum(name='Marketplace', description='Trade services'),
                Forum(name='Exploits & Vulnerabilities', description='Research'),
                Forum(name='Data Dumps', description='Leaks')
            ]
            db.session.bulk_save_objects(forums)
            db.session.commit()

        try:
            # Normalize existing users to a single shared default media path.
            User.query.filter(User.pfp_url.in_([
                '/static/img/default_pfp.png',
                '/static/img/default_banner.png',
                '/static/img/default_profile.png',
                '/static/DEFAULT.JPG',
                '/static/DEFAULT.PNG'
            ])).update(
                {User.pfp_url: DEFAULT_MEDIA_URL}, synchronize_session=False
            )
            User.query.filter(User.banner_url.in_([
                '/static/img/default_banner.png',
                '/static/img/default_pfp.png',
                '/static/img/default_profile.png',
                '/static/DEFAULT.JPG',
                '/static/DEFAULT.PNG'
            ])).update(
                {User.banner_url: DEFAULT_MEDIA_URL}, synchronize_session=False
            )

            # Disable legacy insecure seeded admin account if it still exists.
            legacy_admin = User.query.filter_by(username='Admin').first()
            if legacy_admin and legacy_admin.password and check_password_hash(legacy_admin.password, 'admin123'):
                legacy_admin.is_admin = False
                legacy_admin.is_owner = False
                legacy_admin.is_middleman = False
                legacy_admin.password = generate_password_hash(os.urandom(24).hex())
                print("Security: Disabled legacy Admin/admin123 seeded account.")

            db.session.commit()
        except Exception as e:
            db.session.rollback()
            print(f"Migration warning (default media/admin hardening skipped): {e}")

# Ensure schema auto-migrations run in both gunicorn and direct runs.
init_db()

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    # In production, gunicorn handles the serving, but this fallback is good for local testing
    socketio.run(app, host='0.0.0.0', port=port, debug=False, allow_unsafe_werkzeug=True)

